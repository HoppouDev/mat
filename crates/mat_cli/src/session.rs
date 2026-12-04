//! The session file `scan` starts and `filter` narrows: a header naming the process and value
//! type, then one `<hex addr> <value>` line per candidate. For an unknown-value scan the
//! candidates live in a snapshot file next to it until there are few enough to list.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use mat::{Cand, ValueType};

const MAGIC: &str = "# mat 2";

#[derive(Debug, PartialEq)]
pub struct Session {
    pub pid: i32,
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
        let (mut pid, mut ty, mut align, mut snapshot) = (None, None, None, None);
        for field in fields.split_whitespace() {
            let (k, v) = field.split_once('=').context("expected key=value")?;
            match k {
                "pid" => pid = Some(v.parse()?),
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
            ty,
            align,
            snapshot,
            cands,
        })
    }

    pub fn len(&self) -> anyhow::Result<u64> {
        Ok(match &self.snapshot {
            Some(s) => mat::snapshot_len(&mut File::open(s)?, self.ty, self.align)?,
            None => self.cands.len() as u64,
        })
    }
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
    }
}
