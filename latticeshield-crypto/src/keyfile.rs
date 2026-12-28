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
//! On disk (`save_signing_key`, `load_signing_key` and the verifying-key pair; cargo
//! feature `keyfile-io`):
//! a save writes a temporary file in the target's directory and renames it over the
//! target, so a failed save leaves the old file as it was (except a failed sync of
//! the directory after the rename: that error is returned with the new file in place); signing-key files are
//! created with mode 0600 (verifying-key files 0644). On Unix a signing-key file that
//! group or others may read or write is refused. Errors name the path, never the
//! content; buffers holding a signing-key file are wiped.

use sha2::{Digest, Sha384};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::sig::{verifying_key_len, SigningKey, VerifyingKey, SEED_LEN};
use crate::suite::SignatureAlgorithm;

#[cfg(feature = "keyfile-io")]
mod io;
#[cfg(feature = "keyfile-io")]
pub use io::*;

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

/// SHA-384 over the encoded verifying-key file (header included, so the
/// algorithm is bound), as 96 lowercase hex characters.
pub fn fingerprint(key: &VerifyingKey) -> String {
    Sha384::digest(encode_verifying_key(key))
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
