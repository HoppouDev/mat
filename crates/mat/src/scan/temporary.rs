//! A file for a session that no other program can open and that is gone when it is closed.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::{Error, Result};

/// Creates the file in the best folder that takes it.
pub(crate) fn file() -> Result<File> {
    // Only Unix names the temp folder this way.
    let chosen = std::env::var_os("TMPDIR").filter(|_| cfg!(unix));
    create_in(&folders(chosen.map(PathBuf::from)))
}

/// Returns the folders that may hold the file, best first, or only the one the user has `chosen`.
// It can be as large as the target's memory, so it belongs in `/var/tmp`, while `/tmp` is often kept in memory itself.
fn folders(chosen: Option<PathBuf>) -> Vec<PathBuf> {
    match chosen {
        Some(folder) => vec![folder],
        None if cfg!(unix) => vec!["/var/tmp".into(), std::env::temp_dir()],
        None => vec![std::env::temp_dir()],
    }
}

/// Creates the file in the first of `folders` where that works.
fn create_in(folders: &[PathBuf]) -> Result<File> {
    static MADE: AtomicUsize = AtomicUsize::new(0);
    let mut failed = Vec::new();
    for folder in folders {
        let n = MADE.fetch_add(1, Ordering::Relaxed);
        let path = folder.join(format!("mat-{}-{n}.mat", std::process::id()));
        match create(&path) {
            Ok(file) => return Ok(file),
            Err(e) => failed.push(format!("creating {}: {e}", path.display())),
        }
    }
    Err(Error::Io(std::io::Error::other(failed.join(", "))))
}

/// Creates the file at `path` for this user alone, and takes away its name.
// Without a name it is gone even when the program is killed.
#[cfg(unix)]
fn create(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = OpenOptions::new();
    let file = opts.read(true).write(true).create_new(true).mode(0o600);
    let file = file.open(path)?;
    std::fs::remove_file(path)?;
    Ok(file)
}

/// Creates the file at `path`, which no other program can open and which the system deletes once it is closed.
#[cfg(windows)]
fn create(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    /// `FILE_FLAG_DELETE_ON_CLOSE` of `CreateFileW`.
    const DELETE_ON_CLOSE: u32 = 0x0400_0000;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    opts.share_mode(0).custom_flags(DELETE_ON_CLOSE).open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_goes_to_disk_unless_the_user_chose_a_folder() {
        assert_eq!(folders(Some("/x/y".into())), [Path::new("/x/y")]);
        let all = folders(None);
        assert_eq!(all.last(), Some(&std::env::temp_dir()));
        assert_eq!(all[0] == Path::new("/var/tmp"), cfg!(unix));
    }

    #[test]
    fn it_reads_back_and_leaves_nothing_behind() {
        let folder = std::env::temp_dir().join(format!("mat-temporary-{}", std::process::id()));
        std::fs::create_dir(&folder).unwrap();
        let count = || std::fs::read_dir(&folder).unwrap().count();
        // A sandbox may allow only the second folder.
        let folders = ["/no/such/folder".into(), folder.clone()];
        let file = create_in(&folders).unwrap();
        // A program that is killed would leave this name behind.
        assert_eq!(count(), usize::from(cfg!(windows)));
        let mut session = crate::Session::open(file).unwrap();
        assert!(session.undo().is_err());
        drop(session);
        let left = count();
        std::fs::remove_dir(&folder).unwrap();
        assert_eq!(left, 0);
        let refused = create_in(&folders[..1]).unwrap_err().to_string();
        assert!(refused.contains("no/such/folder"), "{refused}");
    }
}
