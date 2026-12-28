//! Key files on disk (cargo feature `keyfile-io`); see the parent module docs.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use thiserror::Error;
use zeroize::Zeroizing;

use super::{
    decode_signing_key, decode_verifying_key, encode_signing_key, encode_verifying_key,
    KeyFileError, HEADER_LEN,
};
use crate::sig::{verifying_key_len, SigningKey, VerifyingKey, SEED_LEN};
use crate::suite::SignatureAlgorithm;

/// Error reading or writing a key file; names the path, never the content.
#[derive(Debug, Error)]
pub enum KeyFileIoError {
    #[error("{}: {reason}", path.display())]
    Io {
        path: PathBuf,
        reason: std::io::Error,
    },
    #[error("{}: {reason}", path.display())]
    Format { path: PathBuf, reason: KeyFileError },
    #[error("{}: signing key file has mode {mode:o}, readable or writable by group or others; run chmod 600", path.display())]
    InsecurePermissions { path: PathBuf, mode: u32 },
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> KeyFileIoError + '_ {
    move |reason| KeyFileIoError::Io {
        path: path.to_path_buf(),
        reason,
    }
}

/// Writes `bytes` to a new temporary file next to `path` with `mode`, then
/// renames it over `path`; the temporary file is removed on failure.
fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), KeyFileIoError> {
    let name = path.file_name().ok_or_else(|| {
        io_err(path)(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a file path",
        ))
    })?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".tmp-{}-{nanos}", std::process::id()));
    let tmp = path.with_file_name(tmp_name);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, mode);
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = opts.open(&tmp).map_err(io_err(path))?;
    let written = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&tmp, path));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(io_err(path)(e));
    }
    sync_parent(path).map_err(io_err(path))
}

/// Makes the rename durable by syncing the parent directory. Only a platform or
/// file system that cannot sync a directory (`Unsupported`, `EINVAL`) is skipped.
/// When this sync fails the save returns the error although the new file is
/// already in place under `path` (the rename succeeded; only its durability is
/// unconfirmed).
fn sync_parent(path: &Path) -> std::io::Result<()> {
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

fn not_regular(path: &Path) -> KeyFileIoError {
    let e = std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file");
    io_err(path)(e)
}

/// Reads at most `limit` bytes of the regular file at `path` into a buffer that
/// never reallocates (so no unwiped copy is left behind) and is wiped on drop.
fn read_bounded(
    path: &Path,
    limit: usize,
    private: bool,
) -> Result<Zeroizing<Vec<u8>>, KeyFileIoError> {
    // Checked before opening (opening a FIFO without a writer blocks), opened
    // non-blocking in case the path changes in between, and checked again on the
    // opened descriptor.
    if !std::fs::metadata(path).map_err(io_err(path))?.is_file() {
        return Err(not_regular(path));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut opts, libc::O_NONBLOCK);
    let file = opts.open(path).map_err(io_err(path))?;
    let meta = file.metadata().map_err(io_err(path))?;
    if !meta.is_file() {
        return Err(not_regular(path));
    }
    #[cfg(unix)]
    if private {
        let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777;
        if mode & 0o066 != 0 {
            let path = path.to_path_buf();
            return Err(KeyFileIoError::InsecurePermissions { path, mode });
        }
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut buf = Zeroizing::new(Vec::with_capacity(limit + 1));
    file.take(limit as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(io_err(path))?;
    Ok(buf)
}

fn format_err(path: &Path) -> impl FnOnce(KeyFileError) -> KeyFileIoError + '_ {
    move |reason| KeyFileIoError::Format {
        path: path.to_path_buf(),
        reason,
    }
}

/// Saves a signing-key file (mode 0600) atomically.
pub fn save_signing_key(path: &Path, key: &SigningKey) -> Result<(), KeyFileIoError> {
    write_atomic(path, &encode_signing_key(key), 0o600)
}

/// Saves a verifying-key file (mode 0644) atomically.
pub fn save_verifying_key(path: &Path, key: &VerifyingKey) -> Result<(), KeyFileIoError> {
    write_atomic(path, &encode_verifying_key(key), 0o644)
}

/// Loads a signing-key file; on Unix refuses one that group or others can access.
pub fn load_signing_key(path: &Path) -> Result<SigningKey, KeyFileIoError> {
    let bytes = read_bounded(path, HEADER_LEN + SEED_LEN, true)?;
    decode_signing_key(&bytes).map_err(format_err(path))
}

/// Loads a verifying-key file.
pub fn load_verifying_key(path: &Path) -> Result<VerifyingKey, KeyFileIoError> {
    let max = [SignatureAlgorithm::MlDsa65, SignatureAlgorithm::MlDsa87]
        .map(verifying_key_len)
        .into_iter()
        .max()
        .unwrap_or(0);
    let bytes = read_bounded(path, HEADER_LEN + max, false)?;
    decode_verifying_key(&bytes).map_err(format_err(path))
}
