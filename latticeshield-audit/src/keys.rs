//! SLH-DSA-SHA2-256s key pair, its key files, and the pairs of keys a log uses.
//!
//! File layout: `magic "LSA1" (4 B) | kind u8 | algorithm id u8 | key`. Kinds are those
//! of `LSK2` files: `0x01` signing key, `0x02` verifying key. Algorithm id `0x01` is
//! SLH-DSA-SHA2-256s. The key is the FIPS 205 encoding: 128 bytes
//! (`SK.seed | SK.prf | PK.seed | PK.root`) for the signing key, 64 bytes
//! (`PK.seed | PK.root`) for the verifying key.
//!
//! On disk the rules are those of `latticeshield_crypto::keyfile`: atomic save through a
//! temporary file, signing keys created 0600 and refused when group or others may read
//! or write them, errors that name the path and never the content.
//!
//! The ML-DSA-87 key of a log is an `LSK2` file: use `latticeshield_crypto::keyfile`.

use std::hash::{BuildHasher, RandomState};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use latticeshield_crypto::keyfile::KeyKind;
use latticeshield_crypto::sig;
use latticeshield_crypto::suite::SignatureAlgorithm;
use rand_core::CryptoRngCore;
use sha2::{Digest, Sha384};
use slh_dsa::Sha2_256s;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::disk::{create_beside, sync_parent};
use crate::format::hex;

pub const MAGIC: [u8; 4] = *b"LSA1";
pub const HEADER_LEN: usize = 6;
const ALGORITHM_ID: u8 = 0x01;
/// FIPS 205 `n` of SLH-DSA-SHA2-256s.
const N: usize = 32;
const SIGNING_KEY_LEN: usize = 4 * N;
const VERIFYING_KEY_LEN: usize = 2 * N;

/// Why the bytes of an SLH-DSA key file were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum KeyFormatError {
    #[error("key file is shorter than its header")]
    Truncated,
    #[error("not a LatticeShield audit (SLH-DSA) key file")]
    BadMagic,
    #[error("unknown key kind 0x{0:02x}")]
    UnknownKind(u8),
    #[error("unknown signature algorithm id 0x{0:02x}")]
    UnknownAlgorithm(u8),
    #[error("expected a {expected:?} key file, found a {found:?} key file")]
    WrongKind { expected: KeyKind, found: KeyKind },
    #[error("key file body is {actual} bytes, expected {expected}")]
    WrongLength { expected: usize, actual: usize },
    #[error("the public half of the signing key does not match its secret half")]
    KeyPairMismatch,
}

/// Error reading or writing an SLH-DSA key file; names the path, never the content.
#[derive(Debug, Error)]
pub enum KeyIoError {
    #[error("{}: {reason}", path.display())]
    Io {
        path: PathBuf,
        reason: std::io::Error,
    },
    #[error("{}: {reason}", path.display())]
    Format {
        path: PathBuf,
        reason: KeyFormatError,
    },
    #[error("{}: signing key file has mode {mode:o}, readable or writable by group or others; run chmod 600", path.display())]
    InsecurePermissions { path: PathBuf, mode: u32 },
}

/// The ML-DSA key of an audit log must be ML-DSA-87.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("the audit log needs an ML-DSA-87 key, got {0:?}")]
pub struct NotMlDsa87(pub SignatureAlgorithm);

/// Secret SLH-DSA-SHA2-256s key, wiped on drop; deliberately not `Debug` or `Clone`.
pub struct SlhSigningKey(pub(crate) Box<slh_dsa::SigningKey<Sha2_256s>>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlhVerifyingKey(pub(crate) slh_dsa::VerifyingKey<Sha2_256s>);

impl SlhSigningKey {
    /// Generates a key from 96 bytes of `rng` (`SK.seed | SK.prf | PK.seed`). Takes
    /// about a tenth of the time of a signature.
    pub fn generate(rng: &mut impl CryptoRngCore) -> Self {
        let mut seeds = Zeroizing::new([0u8; 3 * N]);
        rng.fill_bytes(seeds.as_mut());
        Self::from_seeds(&seeds[..])
    }

    /// `seeds` is `SK.seed | SK.prf | PK.seed`, 96 bytes.
    pub(crate) fn from_seeds(seeds: &[u8]) -> Self {
        let (sk_seed, rest) = seeds.split_at(N);
        let (sk_prf, pk_seed) = rest.split_at(N);
        // The only entry point of `slh-dsa` that takes the seeds and not a rand_core 0.10
        // RNG; hidden from its docs, and the dependency is pinned to one exact version.
        Self(Box::new(slh_dsa::SigningKey::slh_keygen_internal(
            sk_seed, sk_prf, pk_seed,
        )))
    }

    pub fn verifying_key(&self) -> SlhVerifyingKey {
        let public: &slh_dsa::VerifyingKey<Sha2_256s> = (*self.0).as_ref();
        SlhVerifyingKey(public.clone())
    }
}

fn header(kind: KeyKind) -> [u8; HEADER_LEN] {
    let kind = match kind {
        KeyKind::Signing => 0x01,
        KeyKind::Verifying => 0x02,
    };
    let [a, b, c, d] = MAGIC;
    [a, b, c, d, kind, ALGORITHM_ID]
}

/// Checks the header and the body length; returns the key bytes.
fn parse(bytes: &[u8], expected: KeyKind) -> Result<&[u8], KeyFormatError> {
    if bytes.len() < HEADER_LEN {
        return Err(KeyFormatError::Truncated);
    }
    let (head, body) = bytes.split_at(HEADER_LEN);
    if head[..4] != MAGIC {
        return Err(KeyFormatError::BadMagic);
    }
    let found = [KeyKind::Signing, KeyKind::Verifying]
        .into_iter()
        .find(|k| header(*k)[4] == head[4])
        .ok_or(KeyFormatError::UnknownKind(head[4]))?;
    if head[5] != ALGORITHM_ID {
        return Err(KeyFormatError::UnknownAlgorithm(head[5]));
    }
    if found != expected {
        return Err(KeyFormatError::WrongKind { expected, found });
    }
    let expected = match expected {
        KeyKind::Signing => SIGNING_KEY_LEN,
        KeyKind::Verifying => VERIFYING_KEY_LEN,
    };
    if body.len() != expected {
        let actual = body.len();
        return Err(KeyFormatError::WrongLength { expected, actual });
    }
    Ok(body)
}

/// The signing-key file, wiped when dropped (copies the caller makes are not).
pub fn encode_signing_key(key: &SlhSigningKey) -> Zeroizing<Vec<u8>> {
    let body = Zeroizing::new(key.0.to_bytes());
    Zeroizing::new([&header(KeyKind::Signing)[..], &body[..]].concat())
}

pub fn encode_verifying_key(key: &SlhVerifyingKey) -> Vec<u8> {
    [&header(KeyKind::Verifying)[..], &key.0.to_bytes()[..]].concat()
}

/// Decodes a signing-key file and recomputes `PK.root` from the seeds, so every key
/// that loads is a consistent pair. The caller must wipe `bytes` after use.
pub fn decode_signing_key(bytes: &[u8]) -> Result<SlhSigningKey, KeyFormatError> {
    let body = parse(bytes, KeyKind::Signing)?;
    let key = SlhSigningKey::from_seeds(&body[..3 * N]);
    if key.verifying_key().0.to_bytes()[N..] != body[3 * N..] {
        return Err(KeyFormatError::KeyPairMismatch);
    }
    Ok(key)
}

pub fn decode_verifying_key(bytes: &[u8]) -> Result<SlhVerifyingKey, KeyFormatError> {
    let body = parse(bytes, KeyKind::Verifying)?;
    // `parse` checked the length, the only thing this conversion can refuse.
    slh_dsa::VerifyingKey::try_from(body)
        .map(SlhVerifyingKey)
        .map_err(|_| KeyFormatError::WrongLength {
            expected: VERIFYING_KEY_LEN,
            actual: body.len(),
        })
}

/// SHA-384 over the encoded verifying-key file, as 96 lower-case hex characters.
pub fn fingerprint(key: &SlhVerifyingKey) -> String {
    hex(&Sha384::digest(encode_verifying_key(key)))
}

fn io_error(path: &Path) -> impl FnOnce(std::io::Error) -> KeyIoError + '_ {
    move |reason| KeyIoError::Io {
        path: path.to_path_buf(),
        reason,
    }
}

/// Writes `bytes` to a new temporary file next to `path` with `mode`, then renames it
/// over `path`; the temporary file is removed on failure.
fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), KeyIoError> {
    let name = path.file_name().ok_or_else(|| {
        let e = std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a file path");
        io_error(path)(e)
    })?;
    let (tmp, mut file) = create_beside(path, mode, || {
        // 64 random bits: `RandomState` is the hasher the standard library seeds from the
        // random generator of the operating system. This is a file name, not a secret.
        let random = RandomState::new().hash_one(std::process::id());
        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(name);
        tmp_name.push(format!(".tmp-{random:016x}"));
        tmp_name
    })
    .map_err(io_error(path))?;
    let written = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&tmp, path));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(io_error(path)(e));
    }
    sync_parent(path).map_err(io_error(path))
}

/// Reads the regular file at `path`, at most one byte more than `limit`, into a buffer
/// that never reallocates and is wiped on drop. Also returns the length of the file.
fn read_bounded(
    path: &Path,
    limit: usize,
    private: bool,
) -> Result<(Zeroizing<Vec<u8>>, u64), KeyIoError> {
    let not_regular = || {
        let e = std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a regular file");
        io_error(path)(e)
    };
    // Checked before opening, because opening a FIFO without a writer blocks, and again
    // on the open file.
    if !std::fs::metadata(path).map_err(io_error(path))?.is_file() {
        return Err(not_regular());
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK);
    let file = options.open(path).map_err(io_error(path))?;
    let meta = file.metadata().map_err(io_error(path))?;
    if !meta.is_file() {
        return Err(not_regular());
    }
    #[cfg(unix)]
    if private {
        let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777;
        if mode & 0o066 != 0 {
            let path = path.to_path_buf();
            return Err(KeyIoError::InsecurePermissions { path, mode });
        }
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut buf = Zeroizing::new(Vec::with_capacity(limit + 1));
    file.take(limit as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(io_error(path))?;
    Ok((buf, meta.len()))
}

/// `len` is the length of the file, of which only the start was read and decoded.
fn format_error(path: &Path, len: u64) -> impl FnOnce(KeyFormatError) -> KeyIoError + '_ {
    move |mut reason| {
        if let KeyFormatError::WrongLength { actual, .. } = &mut reason {
            *actual = usize::try_from(len).unwrap_or(usize::MAX) - HEADER_LEN;
        }
        let path = path.to_path_buf();
        KeyIoError::Format { path, reason }
    }
}

/// Saves a signing-key file (mode 0600) atomically.
pub fn save_signing_key(path: &Path, key: &SlhSigningKey) -> Result<(), KeyIoError> {
    write_atomic(path, &encode_signing_key(key), 0o600)
}

/// Saves a verifying-key file (mode 0644) atomically.
pub fn save_verifying_key(path: &Path, key: &SlhVerifyingKey) -> Result<(), KeyIoError> {
    write_atomic(path, &encode_verifying_key(key), 0o644)
}

/// Loads a signing-key file; on Unix refuses one that group or others can access.
pub fn load_signing_key(path: &Path) -> Result<SlhSigningKey, KeyIoError> {
    let (bytes, len) = read_bounded(path, HEADER_LEN + SIGNING_KEY_LEN, true)?;
    decode_signing_key(&bytes).map_err(format_error(path, len))
}

pub fn load_verifying_key(path: &Path) -> Result<SlhVerifyingKey, KeyIoError> {
    let (bytes, len) = read_bounded(path, HEADER_LEN + VERIFYING_KEY_LEN, false)?;
    decode_verifying_key(&bytes).map_err(format_error(path, len))
}

/// The two public keys that verify a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyingKeys {
    pub(crate) slh: SlhVerifyingKey,
    pub(crate) ml: sig::VerifyingKey,
}

impl VerifyingKeys {
    pub fn new(slh: SlhVerifyingKey, ml: sig::VerifyingKey) -> Result<Self, NotMlDsa87> {
        match ml.algorithm() {
            SignatureAlgorithm::MlDsa87 => Ok(Self { slh, ml }),
            other => Err(NotMlDsa87(other)),
        }
    }
}

/// The two secret keys that sign the checkpoints of a log.
#[cfg_attr(not(unix), allow(dead_code))] // only the writer signs
pub struct SigningKeys {
    pub(crate) slh: SlhSigningKey,
    pub(crate) ml: sig::SigningKey,
    verifying: VerifyingKeys,
}

impl SigningKeys {
    pub fn new(slh: SlhSigningKey, ml: sig::SigningKey) -> Result<Self, NotMlDsa87> {
        let verifying = VerifyingKeys::new(slh.verifying_key(), ml.verifying_key())?;
        Ok(Self { slh, ml, verifying })
    }

    pub fn verifying_keys(&self) -> &VerifyingKeys {
        &self.verifying
    }
}
