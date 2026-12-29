//! Release signature files: a detached ML-DSA-87 signature of a release file (such as
//! `checksums.txt`) for one release tag, made offline by the maintainer.
//!
//! Layout: `magic "LSS1" (4 B) | algorithm id u8 | key id (48 B) | tag length u8 | tag |
//! signature`. The only algorithm id accepted is `0x02`, ML-DSA-87, numbered as in
//! [`crate::keyfile`]. The key id is the SHA-384 fingerprint of the signer's verifying-key
//! file. The tag is 1 to 64 bytes of `[A-Za-z0-9._+-]`
//! and does not start with `-`, which would read as a command-line option.
//!
//! The signed message, under [`RELEASE_CONTEXT`], is `tag length u8 | tag | file`, with the
//! exact bytes of the file: an old file with its old signature is not a new release. The
//! magic, algorithm id and key id are not signed: they only select the error, and changing
//! them never makes a file verify.

use rand_core::CryptoRngCore;
use sha2::{Digest, Sha384};
use thiserror::Error;

use crate::keyfile;
use crate::sig::{self, Signature, SigningKey, VerifyingKey, RELEASE_CONTEXT};
use crate::suite::{SignatureAlgorithm, SuiteId};
use crate::wire::KEY_ID_LEN;

pub const MAGIC: [u8; 4] = *b"LSS1";
/// Longest release tag, in bytes.
pub const MAX_TAG_LEN: usize = 64;
const ALGORITHM: SignatureAlgorithm = SignatureAlgorithm::MlDsa87;
const ALGORITHM_ID: u8 = 0x02;
/// Everything before the tag.
const HEADER_LEN: usize = MAGIC.len() + 1 + KEY_ID_LEN + 1;

const SIGNATURE_LEN: usize = SuiteId::P384MlKem1024.params().signature_len;
/// Length of a file of the layout before the tag was added; a tagged file is longer.
const UNTAGGED_FILE_LEN: usize = HEADER_LEN - 1 + SIGNATURE_LEN;

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ReleaseSigError {
    #[error("a release tag is 1 to 64 characters of A-Z, a-z, 0-9 and . _ + -, and does not start with -")]
    InvalidTag,
    #[error("this is an {0} key: releases are signed with ML-DSA-87")]
    UnsupportedKey(SignatureAlgorithm),
    #[error("malformed release signature file: shorter than its header")]
    Truncated,
    #[error("malformed release signature file: it does not start with LSS1")]
    BadMagic,
    #[error("unsupported signature algorithm 0x{0:02x}{name}: releases are signed with ML-DSA-87", name = if *.0 == 0x01 { " (ML-DSA-65)" } else { "" })]
    UnsupportedAlgorithm(u8),
    /// `expected` is the length for the tag length stored in the file.
    #[error("malformed release signature file: {actual} bytes, expected {expected}")]
    WrongLength { expected: usize, actual: usize },
    /// The layout before the tag was added: `LSS1 | 0x02 | key id | signature`.
    #[error("this is the earlier release signature format, without a tag: sign the file again with --tag")]
    Untagged,
    #[error("malformed release signature file: it holds an invalid release tag")]
    MalformedTag,
    /// Fingerprints of the key named in the signature file and of the given key.
    #[error("signed by another key: the signature names SHA-384:{signer}, the given verifying key is SHA-384:{given}")]
    WrongKey { signer: String, given: String },
    #[error("signed for release {signed}, expected {expected}")]
    WrongTag { signed: String, expected: String },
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

fn is_tag(tag: &[u8]) -> bool {
    (1..=MAX_TAG_LEN).contains(&tag.len())
        && tag[0] != b'-'
        && tag
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(b))
}

/// SHA-384 of the verifying-key file: the raw bytes of [`keyfile::fingerprint`].
fn key_id(key: &VerifyingKey) -> [u8; KEY_ID_LEN] {
    Sha384::digest(keyfile::encode_verifying_key(key)).into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `tag length | tag | rest`; `tag` passed [`is_tag`], so its length fits one byte.
fn with_tag(tag: &str, rest: &[u8]) -> Vec<u8> {
    [&[tag.len() as u8], tag.as_bytes(), rest].concat()
}

/// The signature file of `file` for the release `tag`, signed with `key` (ML-DSA-87 only).
pub fn sign(
    key: &SigningKey,
    tag: &str,
    file: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<Vec<u8>, ReleaseSigError> {
    check_key(key.algorithm())?;
    if !is_tag(tag.as_bytes()) {
        return Err(ReleaseSigError::InvalidTag);
    }
    let signature = sig::sign(key, &with_tag(tag, file), RELEASE_CONTEXT, rng)
        .map_err(|_| ReleaseSigError::SigningFailed)?;
    Ok([
        &MAGIC[..],
        &[ALGORITHM_ID],
        &key_id(&key.verifying_key()),
        &with_tag(tag, signature.as_bytes()),
    ]
    .concat())
}

/// Checks that `signature_file` is a release signature by `key` of exactly `file` for the
/// release `tag`. The key id and the tag are compared before verifying, so a signature by
/// another key or for another release is reported as that and not as
/// [`ReleaseSigError::Invalid`].
pub fn verify(
    key: &VerifyingKey,
    tag: &str,
    file: &[u8],
    signature_file: &[u8],
) -> Result<(), ReleaseSigError> {
    check_key(key.algorithm())?;
    if !is_tag(tag.as_bytes()) {
        return Err(ReleaseSigError::InvalidTag);
    }

    if signature_file.len() < HEADER_LEN {
        return Err(ReleaseSigError::Truncated);
    }
    let (header, rest) = signature_file.split_at(HEADER_LEN);
    let (magic, header) = header.split_at(MAGIC.len());
    if magic != MAGIC {
        return Err(ReleaseSigError::BadMagic);
    }
    // Before the exact length, which depends on the algorithm.
    if header[0] != ALGORITHM_ID {
        return Err(ReleaseSigError::UnsupportedAlgorithm(header[0]));
    }
    let signer = &header[1..1 + KEY_ID_LEN];
    let tag_len = usize::from(header[1 + KEY_ID_LEN]);
    // A tagged file cut to this length still starts with its tag. About 1 in 750 untagged
    // files have signature bytes that read as one and are reported as malformed instead.
    let has_tag = rest.get(..tag_len).is_some_and(is_tag);
    if signature_file.len() == UNTAGGED_FILE_LEN && !has_tag {
        return Err(ReleaseSigError::Untagged);
    }
    let expected = HEADER_LEN + tag_len + SIGNATURE_LEN;
    let wrong_length = ReleaseSigError::WrongLength {
        expected,
        actual: signature_file.len(),
    };
    if signature_file.len() != expected {
        return Err(wrong_length);
    }
    let (signed_tag, signature) = rest.split_at(tag_len);
    if !is_tag(signed_tag) {
        return Err(ReleaseSigError::MalformedTag);
    }

    let given = key_id(key);
    if signer != given {
        return Err(ReleaseSigError::WrongKey {
            signer: hex(signer),
            given: hex(&given),
        });
    }
    if signed_tag != tag.as_bytes() {
        return Err(ReleaseSigError::WrongTag {
            signed: String::from_utf8_lossy(signed_tag).into_owned(),
            expected: tag.to_owned(),
        });
    }
    let signature = Signature::from_bytes(ALGORITHM, signature).map_err(|_| wrong_length)?;
    sig::verify(key, &with_tag(tag, file), RELEASE_CONTEXT, &signature)
        .map_err(|_| ReleaseSigError::Invalid)
}
