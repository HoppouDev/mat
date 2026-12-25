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

/// Creates the file at `path`, readable only by `readers`, and fails when something is already there.
// A file that exists would keep its own permissions, and a link would lead to another file.
fn create(path: &Path, readers: Readers) -> anyhow::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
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

/// Opens the file at `path` for reading and writing, and creates it if there is none, readable only by the user.
pub(crate) fn open_private(path: &Path) -> anyhow::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let opening = || format!("opening {}", path.display());
    let file = opts.open(path).with_context(opening)?;
    // A file that was already there keeps its permissions unless they are taken away.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata().with_context(opening)?.permissions().mode();
        if mode & 0o077 != 0 {
            let private = std::fs::Permissions::from_mode(mode & 0o700);
            let taken = file.set_permissions(private);
            taken.with_context(|| format!("making {} private", path.display()))?;
        }
    }
    Ok(file)
}

/// Returns the file a link at `path` leads to, or `path` itself when it is no link or leads nowhere.
fn follow_link(path: &Path) -> PathBuf {
    let is_link = std::fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink());
    let file = is_link.then(|| std::fs::canonicalize(path).ok()).flatten();
    file.unwrap_or_else(|| path.to_owned())
}

/// Returns `path` with `suffix` appended to its file name.
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    s.into()
}

/// Writes `<path>.tmp` with `write` and returns its path, or deletes it when `write` fails.
fn write_beside<T>(
    path: &Path,
    readers: Readers,
    write: impl FnOnce(&mut File) -> anyhow::Result<T>,
) -> anyhow::Result<(PathBuf, T)> {
    let tmp = with_suffix(path, ".tmp");
    // One left by a killed run is in the way, and if it can't be removed, creating the new one fails.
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
        // Renaming a file over a device would replace it for every program on the machine.
        let device = OpenOptions::new().write(true).open(path);
        return write(&mut device.with_context(|| format!("opening {}", path.display()))?);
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
        let mode = |file: File| file.metadata().unwrap().permissions().mode() & 0o777;
        let created = mode(create(&path, Readers::User).unwrap());
        std::fs::remove_file(&path).unwrap();
        let session = mode(open_private(&path).unwrap());
        // One that others could read before is closed to them.
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o644)).unwrap();
        let taken = mode(open_private(&path).unwrap());
        std::fs::remove_file(&path).unwrap();
        assert_eq!([created, session, taken], [0o600; 3]);
    }

    #[test]
    #[cfg(unix)]
    fn a_temporary_file_that_can_not_be_removed_is_left_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("mat-cli-locked-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("dump.bin");
        let tmp = with_suffix(&path, ".tmp");
        std::fs::write(&tmp, "old").unwrap();
        let set_mode = |mode| std::fs::set_permissions(&dir, PermissionsExt::from_mode(mode));
        set_mode(0o500).unwrap();
        // Root may change the folder anyway, which leaves nothing to test.
        let is_locked = std::fs::write(dir.join("probe"), "").is_err();
        let written = write_beside(&path, Readers::User, |f| Ok(f.write_all(b"memory")?));
        set_mode(0o700).unwrap();
        let left = std::fs::read(&tmp);
        std::fs::remove_dir_all(&dir).unwrap();
        if is_locked {
            assert!(written.is_err());
            assert_eq!(left.unwrap(), b"old");
        }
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
