//! Protocol v2 key file format (L21) and SHA-384 verifying-key fingerprint.
//!
//! Layout: `magic "LSK2" (4 B) | kind u8 | algorithm id u8 | body`.
//! Kinds: `0x01` signing key, `0x02` verifying key. Algorithm ids: `0x01`
//! ML-DSA-65, `0x02` ML-DSA-87. The body of a signing-key file is the 32-byte
//! FIPS 204 key generation seed (both algorithms); the signing key is expanded
//! from it on load, so every accepted file gives a consistent key pair. The body
//! of a verifying-key file is the encoded verifying key. Headerless (v1) files are rejected; the v1
//! functions in `signing` are unchanged.
//!
//! On disk ([`save_signing_key`], [`load_signing_key`] and the verifying-key pair):
//! a save writes a temporary file in the target's directory and renames it over the
//! target, so a failed save leaves the old file as it was (except a failed sync of
//! the directory after the rename: that error is returned with the new file in place); signing-key files are
//! created with mode 0600 (verifying-key files 0644). On Unix a signing-key file that
//! group or others may read or write is refused. Errors name the path, never the
//! content; buffers holding a signing-key file are wiped.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha384};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::sig::{verifying_key_len, SigningKey, VerifyingKey, SEED_LEN};
use crate::suite::SignatureAlgorithm;

pub const MAGIC: [u8; 4] = *b"LSK2";
pub const HEADER_LEN: usize = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    Signing,
    Verifying,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum KeyFileError {
    #[error("key file is shorter than its header")]
    Truncated,
    #[error("not a LatticeShield v2 key file (missing header); regenerate the key")]
    BadMagic,
    #[error("unknown key kind 0x{0:02x}")]
    UnknownKind(u8),
    #[error("unknown signature algorithm id 0x{0:02x}")]
    UnknownAlgorithm(u8),
    #[error("expected a {expected:?} key file, found a {found:?} key file")]
    WrongKind { expected: KeyKind, found: KeyKind },
    #[error("key file body is {actual} bytes, expected {expected}")]
    WrongLength { expected: usize, actual: usize },
    #[error("signing and verifying key files use different algorithms")]
    AlgorithmMismatch,
    #[error("signing key does not match the verifying key")]
    KeyPairMismatch,
}

fn kind_id(kind: KeyKind) -> u8 {
    match kind {
        KeyKind::Signing => 0x01,
        KeyKind::Verifying => 0x02,
    }
}

fn algorithm_id(alg: SignatureAlgorithm) -> u8 {
    match alg {
        SignatureAlgorithm::MlDsa65 => 0x01,
        SignatureAlgorithm::MlDsa87 => 0x02,
    }
}

fn encode(kind: KeyKind, alg: SignatureAlgorithm, key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + key.len());
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&[kind_id(kind), algorithm_id(alg)]);
    out.extend_from_slice(key);
    out
}

fn body_length_error(expected: usize, body: &[u8]) -> KeyFileError {
    KeyFileError::WrongLength {
        expected,
        actual: body.len(),
    }
}

/// Checks the header and body length; returns the algorithm and the key bytes.
fn parse(bytes: &[u8], expected: KeyKind) -> Result<(SignatureAlgorithm, &[u8]), KeyFileError> {
    if bytes.len() < HEADER_LEN {
        return Err(KeyFileError::Truncated);
    }
    let (header, body) = bytes.split_at(HEADER_LEN);
    if header[..4] != MAGIC {
        return Err(KeyFileError::BadMagic);
    }
    let found = [KeyKind::Signing, KeyKind::Verifying]
        .into_iter()
        .find(|k| kind_id(*k) == header[4])
        .ok_or(KeyFileError::UnknownKind(header[4]))?;
    let alg = [SignatureAlgorithm::MlDsa65, SignatureAlgorithm::MlDsa87]
        .into_iter()
        .find(|a| algorithm_id(*a) == header[5])
        .ok_or(KeyFileError::UnknownAlgorithm(header[5]))?;
    if found != expected {
        return Err(KeyFileError::WrongKind { expected, found });
    }
    let len = match expected {
        KeyKind::Signing => SEED_LEN,
        KeyKind::Verifying => verifying_key_len(alg),
    };
    if body.len() != len {
        return Err(body_length_error(len, body));
    }
    Ok((alg, body))
}

/// The returned signing-key file holds the secret seed; it is a
/// `Zeroizing<Vec<u8>>`, wiped when dropped (copies the caller makes are not).
pub fn encode_signing_key(key: &SigningKey) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(encode(KeyKind::Signing, key.algorithm(), key.seed()))
}

pub fn encode_verifying_key(key: &VerifyingKey) -> Vec<u8> {
    encode(KeyKind::Verifying, key.algorithm(), key.as_bytes())
}

/// `bytes` holds the secret seed; the caller must wipe that buffer after use
/// (the returned key keeps its own zeroized copy).
pub fn decode_signing_key(bytes: &[u8]) -> Result<SigningKey, KeyFileError> {
    let (alg, body) = parse(bytes, KeyKind::Signing)?;
    // `parse` checked the length; a divergence still reports the body length.
    SigningKey::from_seed(alg, body).map_err(|_| body_length_error(SEED_LEN, body))
}

pub fn decode_verifying_key(bytes: &[u8]) -> Result<VerifyingKey, KeyFileError> {
    let (alg, body) = parse(bytes, KeyKind::Verifying)?;
    VerifyingKey::from_bytes(alg, body).map_err(|_| body_length_error(verifying_key_len(alg), body))
}

/// Decodes a signing-key file and its verifying-key file and checks that the
/// verifying key derived from the seed equals the one in the file, byte for byte.
/// `signing` holds the secret seed; the caller must wipe that buffer after use.
pub fn decode_key_pair(
    signing: &[u8],
    verifying: &[u8],
) -> Result<(SigningKey, VerifyingKey), KeyFileError> {
    let sk = decode_signing_key(signing)?;
    let vk = decode_verifying_key(verifying)?;
    if sk.algorithm() != vk.algorithm() {
        return Err(KeyFileError::AlgorithmMismatch);
    }
    if sk.verifying_key() != vk {
        return Err(KeyFileError::KeyPairMismatch);
    }
    Ok((sk, vk))
}

/// Error reading or writing a key file; names the path, never the content.
#[derive(Debug, Error)]
pub enum KeyFileIoError {
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{}: {source}", path.display())]
    Format { path: PathBuf, source: KeyFileError },
    #[error("{}: signing key file has mode {mode:o}, readable or writable by group or others; run chmod 600", path.display())]
    InsecurePermissions { path: PathBuf, mode: u32 },
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> KeyFileIoError + '_ {
    move |source| KeyFileIoError::Io {
        path: path.to_path_buf(),
        source,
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
    move |source| KeyFileIoError::Format {
        path: path.to_path_buf(),
        source,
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

/// SHA-384 over the encoded verifying-key file (header included, so the
/// algorithm is bound), as 96 lowercase hex characters.
pub fn fingerprint(key: &VerifyingKey) -> String {
    Sha384::digest(encode_verifying_key(key))
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
