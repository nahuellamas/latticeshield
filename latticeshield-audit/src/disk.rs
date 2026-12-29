//! Making a new directory entry durable.

use std::path::Path;

/// Syncs the parent directory of `path`. Only a platform or file system that cannot
/// sync a directory (`Unsupported`, `EINVAL`) is skipped, as `latticeshield_crypto`
/// does for its key files.
pub(crate) fn sync_parent(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        match std::fs::File::open(parent).and_then(|d| d.sync_all()) {
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => Ok(()),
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
