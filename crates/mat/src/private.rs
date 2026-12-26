//! Files that hold a target's memory, which only the user may read.

use std::fs::{File, OpenOptions};
use std::path::Path;

use crate::Result;

/// Opens the file at `path` for reading and writing, and creates it if there is none, readable only by the user.
///
/// On Unix a file that was already there is closed to other users.
///
/// # Errors
///
/// Returns [`crate::Error::Io`] when that fails.
pub fn open_private(path: impl AsRef<Path>) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let file = opts.open(path)?;
    // A file that was already there keeps its permissions unless they are taken away.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata()?.permissions().mode();
        if mode & 0o077 != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(mode & 0o700))?;
        }
    }
    Ok(file)
}
