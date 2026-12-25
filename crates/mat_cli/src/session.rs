//! The session file, a header line and then one `<hex addr> <value>` line per candidate.
//!
//! Older sessions are kept as `<file>.1` to `<file>.5` for `mat undo`.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use mat::{Cand, Pid, Process, Value, ValueType};

use crate::files::{Readers, is_device, open_device, with_suffix, write_beside};

/// The header's start, with the format version.
const MAGIC: &str = "# mat 2";
/// The header's last key, whose file name runs to the end of the line because it can hold spaces.
const SNAPSHOT_KEY: &str = " snapshot=";
/// Sessions kept for undo besides the current one.
// Five steps cover a typical scan, filter, filter, filter, filter run.
const HISTORY: usize = 5;

/// A scan's state between commands.
#[derive(Debug, PartialEq)]
pub(crate) struct Session {
    /// The scanned process.
    pub pid: Pid,
    /// Start time of the scanned run, to catch a reused pid.
    pub start: Option<u64>,
    /// The scanned value type.
    pub ty: ValueType,
    /// Bytes between candidates, or the value size when unset.
    pub align: Option<usize>,
    /// Candidates kept as a snapshot instead of `cands`.
    pub snapshot: Option<PathBuf>,
    /// The candidates and their values at the last step.
    pub cands: Vec<Cand>,
}

impl Session {
    /// Saves the session and moves the one before it into the history.
    ///
    /// A failed write keeps the old session current and deletes this one's snapshot, which nothing else names.
    /// A device such as `/dev/null` is written in place and has no history.
    pub(crate) fn save(&self, path: &Path) -> anyhow::Result<()> {
        if is_device(path) {
            return self.write(&mut open_device(path)?);
        }
        let written = write_beside(path, Readers::User, |file| self.write(file));
        let saved = written.and_then(|(tmp, ())| {
            push_history(path)?;
            std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))
        });
        if saved.is_err()
            && let Some(snap) = &self.snapshot
        {
            // The failed save matters more than a leftover file.
            let _ = std::fs::remove_file(snap);
        }
        saved
    }

    /// Writes the header and the candidates.
    fn write(&self, file: &mut File) -> anyhow::Result<()> {
        let mut out = BufWriter::new(file);
        write!(out, "{MAGIC} pid={} type={}", self.pid, self.ty)?;
        if let Some(t) = self.start {
            write!(out, " start={t}")?;
        }
        if let Some(a) = self.align {
            write!(out, " align={a}")?;
        }
        if let Some(s) = &self.snapshot {
            // Stored as a file name, since the snapshot sits next to the session.
            let name = s.file_name().context("snapshot path has no file name")?;
            let name = (name.to_str())
                .filter(|n| !n.contains(['\n', '\r']))
                .with_context(|| format!("{name:?} can't be stored in a session"))?;
            write!(out, "{SNAPSHOT_KEY}{name}")?;
        }
        writeln!(out)?;
        for (addr, v) in &self.cands {
            // Every NaN prints as `NaN`, but `changed` compares bits, so those are kept.
            match v {
                Value::F32(x) if x.is_nan() => writeln!(out, "{addr:#x} {:#x}", x.to_bits())?,
                Value::F64(x) if x.is_nan() => writeln!(out, "{addr:#x} {:#x}", x.to_bits())?,
                v => writeln!(out, "{addr:#x} {v}")?,
            }
        }
        out.flush()?;
        Ok(())
    }

    /// Loads the session at `path`.
    pub(crate) fn load(path: &Path) -> anyhow::Result<Session> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Session::parse(&text, path).with_context(|| format!("parsing {}", path.display()))
    }

    /// Parses a session read from `path`.
    fn parse(text: &str, path: &Path) -> anyhow::Result<Session> {
        let mut lines = text.lines();
        let header = lines.next().unwrap_or_default();
        let Some((fields, snapshot)) = split_header(header) else {
            bail!("not a mat session (files from older versions of mat need a new scan)");
        };
        let (mut pid, mut start, mut ty, mut align) = (None, None, None, None);
        for field in fields.split_whitespace() {
            let (k, v) = field.split_once('=').context("expected key=value")?;
            match k {
                "pid" => pid = Some(v.parse()?),
                "start" => start = Some(v.parse()?),
                "type" => ty = Some(v.parse::<ValueType>()?),
                "align" => align = Some(v.parse()?),
                // Keys from a newer mat are skipped.
                _ => {}
            }
        }
        let ty = ty.context("header has no type=")?;
        let snapshot = snapshot.map(|name| {
            snapshot_beside(path, name)
                .with_context(|| format!("{name:?} is no name mat gives a snapshot"))
        });
        let cands = lines
            .map(|line| {
                let (addr, v) = line.split_once(' ').context("expected `<addr> <value>`")?;
                let addr = addr.strip_prefix("0x").context("address must be 0x hex")?;
                Ok((usize::from_str_radix(addr, 16)?, parse_value(ty, v)?))
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Session {
            pid: pid.context("header has no pid=")?,
            start,
            ty,
            align,
            snapshot: snapshot.transpose()?,
            cands,
        })
    }

    /// Fails when `p` is not the run that was scanned, because a new process reused its pid.
    pub(crate) fn check_same_run(&self, p: &Process) -> anyhow::Result<()> {
        if !p.is_run_started_at(self.start) {
            bail!(
                "process {} has restarted since the scan because a new process reused its pid, so scan again",
                self.pid
            );
        }
        Ok(())
    }

    /// Counts the candidates, reading the snapshot if there is one.
    pub(crate) fn len(&self) -> anyhow::Result<u64> {
        Ok(match &self.snapshot {
            Some(s) => mat::snapshot_len(&mut File::open(s)?, self.ty, self.align)?,
            None => self.cands.len() as u64,
        })
    }
}

/// Parses a saved value, where a float in `0x` hex gives its bits.
fn parse_value(ty: ValueType, s: &str) -> anyhow::Result<Value> {
    Ok(match (ty, s.strip_prefix("0x")) {
        (ValueType::F32, Some(bits)) => Value::F32(f32::from_bits(u32::from_str_radix(bits, 16)?)),
        (ValueType::F64, Some(bits)) => Value::F64(f64::from_bits(u64::from_str_radix(bits, 16)?)),
        _ => ty.parse(s)?,
    })
}

/// Returns the first `<path>.snap-<n>` that does not exist yet.
pub(crate) fn new_snapshot_path(path: &Path) -> PathBuf {
    let mut n = 0;
    loop {
        let snap = with_suffix(path, &format!(".snap-{n}"));
        if !snap.exists() {
            return snap;
        }
        n += 1;
    }
}

/// Returns the snapshot `name` next to the session at `path`, or `None` unless [`new_snapshot_path`] gives such names.
// Snapshots get deleted, so a session file from someone else must not be able to name any other file.
fn snapshot_beside(path: &Path, name: &str) -> Option<PathBuf> {
    let is_plain = Path::new(name).file_name() == Some(OsStr::new(name));
    let (_, n) = name.rsplit_once(".snap-")?;
    (is_plain && n.parse::<usize>().is_ok()).then(|| path.with_file_name(name))
}

/// Returns the path of the session `n` steps back.
fn generation(path: &Path, n: usize) -> PathBuf {
    with_suffix(path, &format!(".{n}"))
}

/// Splits a header line into its fields and the snapshot's file name, or gives `None` for another kind of file.
fn split_header(header: &str) -> Option<(&str, Option<&str>)> {
    let fields = header.strip_prefix(MAGIC)?;
    Some(match fields.split_once(SNAPSHOT_KEY) {
        Some((fields, name)) => (fields, Some(name)),
        None => (fields, None),
    })
}

/// Returns the snapshot a session uses, reading only its header.
fn snapshot_of(path: &Path) -> Option<PathBuf> {
    let mut header = String::new();
    BufReader::new(File::open(path).ok()?)
        .read_line(&mut header)
        .ok()?;
    let (_, name) = split_header(header.trim_end_matches(['\n', '\r']))?;
    snapshot_beside(path, name?)
}

/// Deletes `snap` unless some session in the history uses it.
fn remove_if_unused(path: &Path, snap: Option<PathBuf>) -> anyhow::Result<()> {
    let Some(snap) = snap else { return Ok(()) };
    let mut sessions =
        std::iter::once(path.to_owned()).chain((1..=HISTORY).map(|n| generation(path, n)));
    if !sessions.any(|s| snapshot_of(&s).as_ref() == Some(&snap)) && snap.exists() {
        std::fs::remove_file(&snap).with_context(|| format!("removing {}", snap.display()))?;
    }
    Ok(())
}

/// Moves the session to `<path>.1`, shifting older ones and dropping the oldest.
fn push_history(path: &Path) -> anyhow::Result<()> {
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

/// Restores `<path>.1`.
pub(crate) fn undo(path: &Path) -> anyhow::Result<()> {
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
            pid: Pid::new(42).unwrap(),
            start: Some(123456),
            ty: ValueType::F32,
            align: Some(1),
            snapshot: Some(new_snapshot_path(&path)),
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
    }

    #[test]
    fn a_nan_keeps_its_bits() {
        let path = std::env::temp_dir().join(format!("mat-cli-nan-{}.txt", std::process::id()));
        // The integer -1 read as a float, a NaN with a payload and the standard one.
        let singles = [u32::MAX, 0x7fc0_1234, f32::NAN.to_bits()];
        let doubles = [u64::MAX, 0x7ff8_0000_0000_1234, f64::NAN.to_bits()];
        let singles = singles.map(|bits| Value::F32(f32::from_bits(bits)));
        let doubles = doubles.map(|bits| Value::F64(f64::from_bits(bits)));
        for values in [singles, doubles] {
            let s = Session {
                pid: Pid::new(42).unwrap(),
                start: None,
                ty: values[0].ty(),
                align: None,
                snapshot: None,
                cands: (0x10..).zip(values).collect(),
            };
            s.write(&mut File::create(&path).unwrap()).unwrap();
            let back = Session::load(&path).unwrap();
            // Compared as bytes, because a NaN does not equal itself.
            let bytes =
                |s: &Session| -> Vec<_> { s.cands.iter().map(|c| c.1.to_bytes()).collect() };
            assert_eq!(bytes(&back), bytes(&s));
        }
        std::fs::remove_file(&path).unwrap();
        // Files from before still load.
        let old = Session::parse("# mat 2 pid=1 type=f32\n0x10 NaN\n", &path).unwrap();
        assert!(matches!(old.cands[0].1, Value::F32(x) if x.is_nan()));
    }

    #[test]
    fn a_session_name_can_hold_spaces() {
        let dir = std::env::temp_dir().join(format!("mat-cli-spaces-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("my scan =1.txt");
        let snap = new_snapshot_path(&path);
        let s = Session {
            pid: Pid::new(42).unwrap(),
            start: Some(7),
            ty: ValueType::U32,
            align: Some(2),
            snapshot: Some(snap.clone()),
            cands: vec![],
        };
        s.save(&path).unwrap();
        let (back, named) = (Session::load(&path).unwrap(), snapshot_of(&path));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(back, s);
        assert_eq!(named, Some(snap));
    }

    #[test]
    #[cfg(unix)]
    fn a_device_is_written_in_place_and_never_moved() {
        let dir = std::env::temp_dir().join(format!("mat-cli-device-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // A link, because only root could show what happens to the device itself.
        let path = dir.join("cands.txt");
        std::os::unix::fs::symlink("/dev/null", &path).unwrap();
        let s = Session {
            pid: Pid::new(42).unwrap(),
            start: None,
            ty: ValueType::U8,
            align: None,
            snapshot: None,
            cands: vec![(0x10, Value::U8(5))],
        };
        let saved = s.save(&path);
        let (is_link, files) = (path.is_symlink(), std::fs::read_dir(&dir).unwrap().count());
        std::fs::remove_dir_all(&dir).unwrap();
        saved.unwrap();
        assert!(is_link && files == 1, "link {is_link}, {files} files");
    }

    #[test]
    fn a_session_can_not_name_a_file_that_is_no_snapshot() {
        let dir = std::env::temp_dir().join(format!("mat-cli-names-{}", std::process::id()));
        let folder = dir.join("shared");
        std::fs::create_dir_all(&folder).unwrap();
        let path = folder.join("cands.txt");
        let files = [dir.join("notes.snap-1"), folder.join("notes.txt")];
        let names = ["../notes.snap-1", files[0].to_str().unwrap(), "notes.txt"];
        for name in names {
            for file in &files {
                std::fs::write(file, "keep").unwrap();
            }
            let planted = format!("# mat 2 pid=1 type=u8 snapshot={name}\n");
            assert!(Session::parse(&planted, &path).is_err(), "{name}");
            std::fs::write(&path, planted).unwrap();
            std::fs::write(generation(&path, 1), "# mat 2 pid=1 type=u8\n").unwrap();
            // Undo drops the planted session and with it the snapshot it names.
            undo(&path).unwrap();
            assert!(files.iter().all(|f| f.exists()), "{name}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failed_save_keeps_the_session_and_its_history() {
        let dir = std::env::temp_dir().join(format!("mat-cli-failed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cands.txt");
        let snap = new_snapshot_path(&path);
        let session = |pid: i32, snapshot: Option<PathBuf>| Session {
            pid: Pid::new(pid).unwrap(),
            start: None,
            ty: ValueType::U32,
            align: None,
            snapshot,
            cands: vec![],
        };
        session(1, None).save(&path).unwrap();
        // A folder where the temporary file goes makes the write fail.
        std::fs::create_dir(with_suffix(&path, ".tmp")).unwrap();
        std::fs::write(&snap, b"").unwrap();
        assert!(session(2, Some(snap.clone())).save(&path).is_err());
        let current = Session::load(&path).unwrap();
        let (moved, left) = (generation(&path, 1).exists(), snap.exists());
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(current, session(1, None));
        assert!(!moved && !left, "moved {moved}, snapshot left {left}");
    }

    #[test]
    fn history_undoes_and_drops_unused_snapshots() {
        let dir = std::env::temp_dir().join(format!("mat-cli-hist-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cands.txt");
        // Generation `n` is tagged with pid `n + 1`, since pids start at 1.
        let session = |n: i32, snapshot: Option<PathBuf>| Session {
            pid: Pid::new(n + 1).unwrap(),
            start: None,
            ty: ValueType::U32,
            align: None,
            snapshot,
            cands: vec![],
        };
        // Generation 0 uses a snapshot, and later ones are lists.
        let snap = new_snapshot_path(&path);
        std::fs::write(&snap, b"").unwrap();
        session(0, Some(snap.clone())).save(&path).unwrap();
        for n in 1..=3 {
            session(n, None).save(&path).unwrap();
        }
        undo(&path).unwrap();
        undo(&path).unwrap();
        assert_eq!(Session::load(&path).unwrap().pid, session(1, None).pid);
        undo(&path).unwrap();
        assert_eq!(Session::load(&path).unwrap().snapshot, Some(snap.clone()));
        // The history is used up.
        assert!(undo(&path).is_err());
        // Pushing past the depth drops generation 0 and its snapshot.
        for n in 1..=HISTORY as i32 + 1 {
            session(n, None).save(&path).unwrap();
            assert_eq!(snap.exists(), n <= HISTORY as i32, "after {n} pushes");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
