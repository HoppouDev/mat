//! Writing output files, which replaces them whole and keeps the target's memory private.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use anyhow::Context;

/// Who may read a file mat creates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Readers {
    /// Only the user, for files that hold the target's memory.
    User,
    /// Everyone the user's umask allows.
    Anyone,
}

/// Creates or empties the file at `path`, and a new one is readable only by `readers`.
fn create(path: &Path, readers: Readers) -> anyhow::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if readers == Readers::User {
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    }
    #[cfg(not(unix))]
    let _ = readers;
    opts.open(path)
        .with_context(|| format!("creating {}", path.display()))
}

/// Returns whether `path` is something other than a file, such as `/dev/null` or a pipe.
pub(crate) fn is_device(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| !m.is_file())
}

/// Opens a device for writing in place.
// Renaming a file over a device would replace it for every program on the machine.
pub(crate) fn open_device(path: &Path) -> anyhow::Result<File> {
    let file = OpenOptions::new().write(true).open(path);
    file.with_context(|| format!("opening {}", path.display()))
}

/// Returns the file a link at `path` leads to, or `path` itself when it is no link or leads nowhere.
pub(crate) fn follow_link(path: &Path) -> PathBuf {
    let is_link = std::fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink());
    let file = is_link.then(|| std::fs::canonicalize(path).ok()).flatten();
    file.unwrap_or_else(|| path.to_owned())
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
    readers: Readers,
    write: impl FnOnce(&mut File) -> anyhow::Result<T>,
) -> anyhow::Result<(PathBuf, T)> {
    let tmp = with_suffix(path, ".tmp");
    // One left by a killed run may be readable by others, and a missing one needs no removal.
    let _ = std::fs::remove_file(&tmp);
    let mut file = create(&tmp, readers)?;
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
///
/// A device is written in place, and a link keeps pointing at its file.
pub(crate) fn replace<T>(
    path: &Path,
    readers: Readers,
    write: impl FnOnce(&mut File) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    if is_device(path) {
        return write(&mut open_device(path)?);
    }
    let path = follow_link(path);
    let (tmp, out) = write_beside(&path, readers, write)?;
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
        let failed = replace(&path, Readers::User, |f| -> anyhow::Result<()> {
            f.write_all(b"half")?;
            bail!("the target exited")
        });
        assert!(failed.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        assert!(!with_suffix(&path, ".tmp").exists());
        replace(&path, Readers::User, |f| Ok(f.write_all(b"new")?)).unwrap();
        let new = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(new, b"new");
    }

    #[test]
    #[cfg(unix)]
    fn other_users_can_not_read_a_private_file() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("mat-cli-private-{}", std::process::id()));
        let file = create(&path, Readers::User).unwrap();
        let mode = file.metadata().unwrap().permissions().mode();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
    }

    #[test]
    #[cfg(unix)]
    fn replacing_a_file_through_a_link_keeps_the_link() {
        let dir = std::env::temp_dir().join(format!("mat-cli-link-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (file, link) = (dir.join("file"), dir.join("link"));
        std::fs::write(&file, "old").unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();
        replace(&link, Readers::Anyone, |f| Ok(f.write_all(b"new")?)).unwrap();
        let (is_link, new) = (link.is_symlink(), std::fs::read(&file).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(is_link);
        assert_eq!(new, b"new");
    }
}
