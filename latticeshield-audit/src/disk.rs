//! New files and durable directory entries.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::path::{Path, PathBuf};

/// 64 random bits for the name of a temporary file: `RandomState` is the hasher the
/// standard library seeds from the random generator of the operating system. Not for
/// secrets.
pub(crate) fn random_suffix() -> u64 {
    RandomState::new().hash_one(std::process::id())
}

/// Creates a file next to `path` that did not exist, with `mode` on Unix, open for reading
/// and appending. Asks `name` again while the name it gave is taken, by a symlink too.
pub(crate) fn create_beside(
    path: &Path,
    mode: u32,
    mut name: impl FnMut() -> OsString,
) -> io::Result<(PathBuf, File)> {
    let mut options = OpenOptions::new();
    options.read(true).append(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    #[cfg(not(unix))]
    let _ = mode;
    loop {
        let new = path.with_file_name(name());
        match options.open(&new) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            result => return result.map(|file| (new, file)),
        }
    }
}

/// Syncs the parent directory of `path`. Only a platform or file system that cannot
/// sync a directory (`Unsupported`, `EINVAL`) is skipped, as `latticeshield_crypto`
/// does for its key files.
pub(crate) fn sync_parent(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        match File::open(parent).and_then(|d| d.sync_all()) {
            Err(e) if e.kind() == io::ErrorKind::Unsupported => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Ok(()),
            r => r,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}
