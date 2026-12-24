//! Files that hold a target's memory, which only the user may read.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use anyhow::Context;

/// Creates or empties the file at `path`, and a new one is readable only by the user.
pub(crate) fn create_private(path: &Path) -> anyhow::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts.open(path)
        .with_context(|| format!("creating {}", path.display()))
}

/// Returns `path` with `suffix` appended to its file name.
pub(crate) fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    s.into()
}

/// Writes `<path>.tmp` with `write` and returns its path, or deletes it when `write` fails.
pub(crate) fn write_beside<T>(
    path: &Path,
    write: impl FnOnce(&mut File) -> anyhow::Result<T>,
) -> anyhow::Result<(PathBuf, T)> {
    let tmp = with_suffix(path, ".tmp");
    // One left by a killed run may be readable by others, and a missing one needs no removal.
    let _ = std::fs::remove_file(&tmp);
    let mut file = create_private(&tmp)?;
    let written = write(&mut file);
    drop(file);
    match written {
        Ok(out) => Ok((tmp, out)),
        Err(e) => {
            // The failure itself matters more than a leftover file.
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Replaces the file at `path` with what `write` writes, and keeps the old one when it fails.
pub(crate) fn replace_private<T>(
    path: &Path,
    write: impl FnOnce(&mut File) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    // A device such as /dev/null is written in place, because a rename would replace it.
    if std::fs::metadata(path).is_ok_and(|m| !m.is_file()) {
        return write(&mut create_private(path)?);
    }
    // A link keeps pointing at its file, and a path that does not exist yet stays as it is.
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    let (tmp, out) = write_beside(&path, write)?;
    std::fs::rename(&tmp, &path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::bail;
    use std::io::Write;

    #[test]
    fn a_failed_write_keeps_the_old_file() {
        let path = std::env::temp_dir().join(format!("mat-cli-replace-{}", std::process::id()));
        std::fs::write(&path, "old").unwrap();
        let failed = replace_private(&path, |f| -> anyhow::Result<()> {
            f.write_all(b"half")?;
            bail!("the target exited")
        });
        assert!(failed.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        assert!(!with_suffix(&path, ".tmp").exists());
        replace_private(&path, |f| Ok(f.write_all(b"new")?)).unwrap();
        let new = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(new, b"new");
    }

    #[test]
    #[cfg(unix)]
    fn other_users_can_not_read_a_private_file() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("mat-cli-private-{}", std::process::id()));
        let file = create_private(&path).unwrap();
        let mode = file.metadata().unwrap().permissions().mode();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
    }
}
