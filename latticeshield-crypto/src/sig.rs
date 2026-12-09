//! Protocol v2 signatures (L21): ML-DSA-65 and ML-DSA-87 (FIPS 204) behind one
//! API keyed by [`SignatureAlgorithm`]. Every signature carries a context
//! string; v2 uses one per role. Backend: `libcrux-ml-dsa`, portable (L8).
//!
//! Verifying-key and signature sizes come from the suite registry.

use libcrux_ml_dsa::{
    ml_dsa_65, ml_dsa_87, KEY_GENERATION_RANDOMNESS_SIZE, SIGNING_RANDOMNESS_SIZE,
};
use rand_core::CryptoRngCore;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::suite::{SignatureAlgorithm, SuiteId, SuiteParams};

/// Context of the server signature over the handshake transcript.
pub const SERVER_HELLO_CONTEXT: &[u8] = b"latticeshield-v2-server-hello";
/// Context of the client signature over the handshake transcript.
pub const CLIENT_AUTH_CONTEXT: &[u8] = b"latticeshield-v2-client-auth";
/// Context of control-plane command signatures.
pub const CLOUD_COMMAND_CONTEXT: &[u8] = b"latticeshield-v2-cloud-command";
/// Longest context FIPS 204 allows.
pub const MAX_CONTEXT_LEN: usize = 255;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum SigError {
    #[error("expected {expected} bytes, got {actual}")]
    WrongLength { expected: usize, actual: usize },
    #[error("signature context is {0} bytes, the maximum is 255")]
    ContextTooLong(usize),
    #[error("key and signature belong to different algorithms")]
    AlgorithmMismatch,
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("signing failed")]
    SigningFailed,
    #[error("signing key and verifying key do not belong together")]
    KeyPairMismatch,
}

fn registry(alg: SignatureAlgorithm) -> &'static SuiteParams {
    match alg {
        SignatureAlgorithm::MlDsa65 => SuiteId::X25519MlKem768.params(),
        SignatureAlgorithm::MlDsa87 => SuiteId::P384MlKem1024.params(),
    }
}

/// Encoded signing key length of `alg` (not part of the wire, so not in the registry).
pub fn signing_key_len(alg: SignatureAlgorithm) -> usize {
    match alg {
        SignatureAlgorithm::MlDsa65 => ml_dsa_65::MLDSA65SigningKey::len(),
        SignatureAlgorithm::MlDsa87 => ml_dsa_87::MLDSA87SigningKey::len(),
    }
}

/// Encoded verifying key length of `alg`, from the suite registry.
pub fn verifying_key_len(alg: SignatureAlgorithm) -> usize {
    registry(alg).verifying_key_len
}

fn checked(expected: usize, bytes: &[u8]) -> Result<(), SigError> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(SigError::WrongLength {
            expected,
            actual: bytes.len(),
        })
    }
}

fn check_context(ctx: &[u8]) -> Result<(), SigError> {
    if ctx.len() > MAX_CONTEXT_LEN {
        return Err(SigError::ContextTooLong(ctx.len()));
    }
    Ok(())
}

/// Secret signing key. Zeroized on drop; deliberately not `Debug`, `Clone` or serializable.
pub struct SigningKey {
    alg: SignatureAlgorithm,
    bytes: Zeroizing<Vec<u8>>,
}

impl SigningKey {
    pub fn from_bytes(alg: SignatureAlgorithm, bytes: &[u8]) -> Result<Self, SigError> {
        checked(signing_key_len(alg), bytes)?;
        Ok(Self {
            alg,
            bytes: Zeroizing::new(bytes.to_vec()),
        })
    }

    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.alg
    }

    /// Secret key bytes, for writing the key file only.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyingKey {
    alg: SignatureAlgorithm,
    bytes: Vec<u8>,
}

impl VerifyingKey {
    pub fn from_bytes(alg: SignatureAlgorithm, bytes: &[u8]) -> Result<Self, SigError> {
        checked(verifying_key_len(alg), bytes)?;
        Ok(Self {
            alg,
            bytes: bytes.to_vec(),
        })
    }

    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.alg
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    alg: SignatureAlgorithm,
    bytes: Vec<u8>,
}

impl Signature {
    pub fn from_bytes(alg: SignatureAlgorithm, bytes: &[u8]) -> Result<Self, SigError> {
        checked(registry(alg).signature_len, bytes)?;
        Ok(Self {
            alg,
            bytes: bytes.to_vec(),
        })
    }

    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.alg
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Generates a key pair of `alg` from 32 bytes of `rng`.
pub fn generate(
    alg: SignatureAlgorithm,
    rng: &mut impl CryptoRngCore,
) -> (SigningKey, VerifyingKey) {
    let mut seed = Zeroizing::new([0u8; KEY_GENERATION_RANDOMNESS_SIZE]);
    rng.fill_bytes(seed.as_mut());
    macro_rules! keygen {
        ($m:ident) => {{
            // libcrux 0.0.12 takes the seed by value and has no zeroize: its copy cannot be wiped.
            let mut kp = $m::portable::generate_key_pair(*seed);
            let sk = Zeroizing::new(kp.signing_key.as_slice().to_vec());
            kp.signing_key.as_mut_slice().zeroize();
            (sk, kp.verification_key.as_slice().to_vec())
        }};
    }
    let (sk, vk) = match alg {
        SignatureAlgorithm::MlDsa65 => keygen!(ml_dsa_65),
        SignatureAlgorithm::MlDsa87 => keygen!(ml_dsa_87),
    };
    (
        SigningKey { alg, bytes: sk },
        VerifyingKey { alg, bytes: vk },
    )
}

/// Pure, hedged ML-DSA signature of `msg` under context `ctx`.
pub fn sign(
    key: &SigningKey,
    msg: &[u8],
    ctx: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<Signature, SigError> {
    check_context(ctx)?;
    let mut randomness = Zeroizing::new([0u8; SIGNING_RANDOMNESS_SIZE]);
    rng.fill_bytes(randomness.as_mut());
    sign_with_randomness(key, msg, ctx, &randomness)
}

fn sign_with_randomness(
    key: &SigningKey,
    msg: &[u8],
    ctx: &[u8],
    randomness: &Zeroizing<[u8; SIGNING_RANDOMNESS_SIZE]>,
) -> Result<Signature, SigError> {
    macro_rules! sign_with {
        ($m:ident, $key:ident) => {{
            let mut raw = Zeroizing::new([0u8; $m::$key::len()]);
            if raw.len() != key.bytes.len() {
                return Err(SigError::SigningFailed);
            }
            raw.copy_from_slice(&key.bytes);
            let mut sk = $m::$key::new(*raw);
            // libcrux 0.0.12 takes the randomness by value and has no zeroize: its copy cannot be wiped.
            let sig = $m::portable::sign(&sk, msg, ctx, **randomness);
            sk.as_mut_slice().zeroize();
            sig.map(|s| s.as_slice().to_vec())
        }};
    }
    let bytes = match key.alg {
        SignatureAlgorithm::MlDsa65 => sign_with!(ml_dsa_65, MLDSA65SigningKey),
        SignatureAlgorithm::MlDsa87 => sign_with!(ml_dsa_87, MLDSA87SigningKey),
    }
    .map_err(|_| SigError::SigningFailed)?;
    Signature::from_bytes(key.alg, &bytes)
}

/// Pairwise consistency: signs a fixed message with a fixed context and
/// verifies it, so a corrupt or mismatched signing key is caught at load time.
pub fn check_key_pair(sk: &SigningKey, vk: &VerifyingKey) -> Result<(), SigError> {
    if sk.alg != vk.alg {
        return Err(SigError::AlgorithmMismatch);
    }
    const MSG: &[u8] = b"pairwise consistency";
    const CTX: &[u8] = b"latticeshield-v2-key-check";
    let randomness = Zeroizing::new([0u8; SIGNING_RANDOMNESS_SIZE]);
    let sig =
        sign_with_randomness(sk, MSG, CTX, &randomness).map_err(|_| SigError::KeyPairMismatch)?;
    verify(vk, MSG, CTX, &sig).map_err(|_| SigError::KeyPairMismatch)
}

/// Verifies `sig` over `msg` under context `ctx`.
pub fn verify(key: &VerifyingKey, msg: &[u8], ctx: &[u8], sig: &Signature) -> Result<(), SigError> {
    check_context(ctx)?;
    if key.alg != sig.alg {
        return Err(SigError::AlgorithmMismatch);
    }
    macro_rules! verify_with {
        ($m:ident, $vk:ident, $sig:ident) => {{
            let vk = key.bytes.as_slice().try_into();
            let s = sig.bytes.as_slice().try_into();
            let vk = $m::$vk::new(vk.map_err(|_| SigError::InvalidSignature)?);
            let s = $m::$sig::new(s.map_err(|_| SigError::InvalidSignature)?);
            $m::portable::verify(&vk, msg, ctx, &s)
        }};
    }
    match key.alg {
        SignatureAlgorithm::MlDsa65 => {
            verify_with!(ml_dsa_65, MLDSA65VerificationKey, MLDSA65Signature)
        }
        SignatureAlgorithm::MlDsa87 => {
            verify_with!(ml_dsa_87, MLDSA87VerificationKey, MLDSA87Signature)
        }
    }
    .map_err(|_| SigError::InvalidSignature)
}
