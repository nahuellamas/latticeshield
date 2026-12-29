//! Release signature files: a detached ML-DSA-87 signature of a release file (such as
//! `checksums.txt`), made offline by the maintainer.
//!
//! Layout: `magic "LSS1" (4 B) | algorithm id u8 | key id (48 B) | signature`. The only
//! algorithm id accepted is `0x02`, ML-DSA-87, numbered as in [`crate::keyfile`]. The key
//! id is the SHA-384 fingerprint of the signer's verifying-key file. The signature covers
//! exactly the bytes of the file under [`RELEASE_CONTEXT`]. The header is not signed: it
//! only selects the error, and a changed header never makes a file verify.

use rand_core::CryptoRngCore;
use sha2::{Digest, Sha384};
use thiserror::Error;

use crate::keyfile;
use crate::sig::{self, Signature, SigningKey, VerifyingKey, RELEASE_CONTEXT};
use crate::suite::{SignatureAlgorithm, SuiteId};
use crate::wire::KEY_ID_LEN;

pub const MAGIC: [u8; 4] = *b"LSS1";
const ALGORITHM: SignatureAlgorithm = SignatureAlgorithm::MlDsa87;
const ALGORITHM_ID: u8 = 0x02;
const HEADER_LEN: usize = MAGIC.len() + 1 + KEY_ID_LEN;
/// Exact length of a release signature file.
pub const SIGNATURE_FILE_LEN: usize = HEADER_LEN + SuiteId::P384MlKem1024.params().signature_len;

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ReleaseSigError {
    #[error("malformed release signature file: {0} bytes, expected {SIGNATURE_FILE_LEN}")]
    WrongLength(usize),
    #[error("malformed release signature file: it does not start with LSS1")]
    BadMagic,
    #[error("unsupported signature algorithm 0x{0:02x}{name}: releases are signed with ML-DSA-87", name = if *.0 == 0x01 { " (ML-DSA-65)" } else { "" })]
    UnsupportedAlgorithm(u8),
    #[error("this is an {0} key: releases are signed with ML-DSA-87")]
    UnsupportedKey(SignatureAlgorithm),
    /// Fingerprints of the key named in the signature file and of the given key.
    #[error("signed by another key: the signature names SHA-384:{signer}, the given verifying key is SHA-384:{given}")]
    WrongKey { signer: String, given: String },
    #[error("signature verification failed: the file or its signature was altered")]
    Invalid,
    #[error("signing failed")]
    SigningFailed,
}

fn check_key(alg: SignatureAlgorithm) -> Result<(), ReleaseSigError> {
    if alg == ALGORITHM {
        Ok(())
    } else {
        Err(ReleaseSigError::UnsupportedKey(alg))
    }
}

/// The signature file of `file`, signed with `key` (ML-DSA-87 only).
pub fn sign(
    key: &SigningKey,
    file: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<Vec<u8>, ReleaseSigError> {
    check_key(key.algorithm())?;
    let signature =
        sig::sign(key, file, RELEASE_CONTEXT, rng).map_err(|_| ReleaseSigError::SigningFailed)?;
    let key_id = Sha384::digest(keyfile::encode_verifying_key(&key.verifying_key()));
    Ok([&MAGIC[..], &[ALGORITHM_ID], &key_id, signature.as_bytes()].concat())
}

/// Checks that `signature_file` is a release signature of exactly `file` by `key`. The key
/// id is compared before verifying, so a signature by another key is
/// [`ReleaseSigError::WrongKey`] and not [`ReleaseSigError::Invalid`].
pub fn verify(
    key: &VerifyingKey,
    file: &[u8],
    signature_file: &[u8],
) -> Result<(), ReleaseSigError> {
    check_key(key.algorithm())?;
    let wrong_length = ReleaseSigError::WrongLength(signature_file.len());
    if signature_file.len() <= MAGIC.len() {
        return Err(wrong_length);
    }
    let (magic, rest) = signature_file.split_at(MAGIC.len());
    if magic != MAGIC {
        return Err(ReleaseSigError::BadMagic);
    }
    // Before the length, which depends on the algorithm.
    if rest[0] != ALGORITHM_ID {
        return Err(ReleaseSigError::UnsupportedAlgorithm(rest[0]));
    }
    if signature_file.len() != SIGNATURE_FILE_LEN {
        return Err(wrong_length);
    }
    let (key_id, signature) = rest[1..].split_at(KEY_ID_LEN);
    let signer: String = key_id.iter().map(|b| format!("{b:02x}")).collect();
    let given = keyfile::fingerprint(key);
    if signer != given {
        return Err(ReleaseSigError::WrongKey { signer, given });
    }
    let signature = Signature::from_bytes(ALGORITHM, signature).map_err(|_| wrong_length)?;
    sig::verify(key, file, RELEASE_CONTEXT, &signature).map_err(|_| ReleaseSigError::Invalid)
}
