//! Protocol v2 signatures (L21): ML-DSA-65 and ML-DSA-87 (FIPS 204) behind one
//! API keyed by [`SignatureAlgorithm`]. Every signature carries a context
//! string; v2 uses one per role. Backend: `libcrux-ml-dsa`, portable (L8).
//!
//! Verifying-key and signature sizes come from the suite registry. A signing key
//! is held and exported as its 32-byte FIPS 204 key generation seed (`xi`); the
//! expanded signing key and the verifying key are always computed from it, so a
//! [`SigningKey`] and its [`SigningKey::verifying_key`] always belong together.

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
/// Context of the bridge's registration request to the control plane.
pub const BRIDGE_REGISTER_CONTEXT: &[u8] = b"latticeshield-v2-bridge-register";
/// Context of the control plane's answer to a registration.
pub const CLOUD_REGISTER_CONTEXT: &[u8] = b"latticeshield-v2-cloud-register";
/// Context of the bridge's heartbeat request to the control plane.
pub const BRIDGE_HEARTBEAT_CONTEXT: &[u8] = b"latticeshield-v2-bridge-heartbeat";
/// Context of the control plane's answer to a heartbeat, which carries its commands.
pub const CLOUD_COMMAND_CONTEXT: &[u8] = b"latticeshield-v2-cloud-command";
/// Context of the offline signature over a release file; only [`crate::relsig`] uses it.
pub const RELEASE_CONTEXT: &[u8] = b"latticeshield-v2-release";
/// Length of the FIPS 204 key generation seed, the stored form of a signing key.
pub const SEED_LEN: usize = KEY_GENERATION_RANDOMNESS_SIZE;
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
}

fn registry(alg: SignatureAlgorithm) -> &'static SuiteParams {
    match alg {
        SignatureAlgorithm::MlDsa65 => SuiteId::X25519MlKem768.params(),
        SignatureAlgorithm::MlDsa87 => SuiteId::P384MlKem1024.params(),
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

/// Secret signing key: the key generation seed, the signing key expanded from it
/// and the matching verifying key. The seed and the expanded key live in heap
/// allocations, so moving a `SigningKey` copies only pointers, and both are
/// zeroized on drop (the copies libcrux takes by value are not, see
/// [`SigningKey::from_seed`]); deliberately not `Debug`, `Clone` or serializable.
pub struct SigningKey {
    alg: SignatureAlgorithm,
    seed: Box<Zeroizing<[u8; SEED_LEN]>>,
    expanded: Zeroizing<Vec<u8>>,
    vk: VerifyingKey,
}

impl SigningKey {
    /// Rebuilds the key pair of `alg` from a 32-byte key generation seed
    /// (FIPS 204 ML-DSA.KeyGen_internal). Every seed gives a valid pair.
    pub fn from_seed(alg: SignatureAlgorithm, seed: &[u8]) -> Result<Self, SigError> {
        checked(SEED_LEN, seed)?;
        let mut s = boxed_seed();
        s.copy_from_slice(seed);
        Ok(Self::expand(alg, s))
    }

    fn expand(alg: SignatureAlgorithm, seed: Box<Zeroizing<[u8; SEED_LEN]>>) -> Self {
        macro_rules! keygen {
            ($m:ident) => {{
                // libcrux 0.0.12 takes the seed by value and has no zeroize: its copy cannot be wiped.
                let mut kp = $m::portable::generate_key_pair(**seed);
                let sk = Zeroizing::new(kp.signing_key.as_slice().to_vec());
                kp.signing_key.as_mut_slice().zeroize();
                (sk, kp.verification_key.as_slice().to_vec())
            }};
        }
        let (expanded, vk) = match alg {
            SignatureAlgorithm::MlDsa65 => keygen!(ml_dsa_65),
            SignatureAlgorithm::MlDsa87 => keygen!(ml_dsa_87),
        };
        Self {
            alg,
            seed,
            expanded,
            vk: VerifyingKey { alg, bytes: vk },
        }
    }

    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.alg
    }

    /// Secret key generation seed, for writing the key file only. Returned as a
    /// slice so it cannot be copied out by dereference; wipe any copy you make.
    pub fn seed(&self) -> &[u8] {
        &self.seed[..]
    }

    /// The verifying key derived from the seed.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.vk.clone()
    }
}

/// A zeroed seed buffer on the heap, filled in place by the caller.
fn boxed_seed() -> Box<Zeroizing<[u8; SEED_LEN]>> {
    Box::new(Zeroizing::new([0u8; SEED_LEN]))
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

/// Generates a key pair of `alg` from a 32-byte seed read from `rng`.
pub fn generate(
    alg: SignatureAlgorithm,
    rng: &mut impl CryptoRngCore,
) -> (SigningKey, VerifyingKey) {
    let mut seed = boxed_seed();
    rng.fill_bytes(&mut seed[..]);
    let sk = SigningKey::expand(alg, seed);
    let vk = sk.verifying_key();
    (sk, vk)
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
            if raw.len() != key.expanded.len() {
                return Err(SigError::SigningFailed);
            }
            raw.copy_from_slice(&key.expanded);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(dead_code)]
    mod acvp {
        include!("../tests/vectors/acvp_mldsa.rs");
    }
    use acvp::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// A key from an expanded ACVP signing key (sigGen vectors publish no seed).
    fn expanded_key(alg: SignatureAlgorithm, sk: &str, pk: &str) -> SigningKey {
        SigningKey {
            alg,
            seed: boxed_seed(),
            expanded: Zeroizing::new(hex(sk)),
            vk: VerifyingKey::from_bytes(alg, &hex(pk)).unwrap(),
        }
    }

    #[test]
    fn bridge_heartbeat_context_text() {
        assert_eq!(
            BRIDGE_HEARTBEAT_CONTEXT,
            b"latticeshield-v2-bridge-heartbeat"
        );
    }

    #[test]
    fn acvp_keygen_seed_expands_to_the_published_signing_key() {
        for (alg, seed, sk) in [
            (SignatureAlgorithm::MlDsa65, KEYGEN65_SEED, KEYGEN65_SK),
            (SignatureAlgorithm::MlDsa87, KEYGEN_SEED, KEYGEN_SK),
        ] {
            let key = SigningKey::from_seed(alg, &hex(seed)).unwrap();
            assert_eq!(*key.expanded, hex(sk), "{alg:?}");
        }
    }

    #[test]
    fn acvp_deterministic_siggen_vectors() {
        // Deterministic ML-DSA is hedged signing with all-zero randomness (FIPS 204, Algorithm 2).
        let cases = [
            (
                SignatureAlgorithm::MlDsa65,
                [
                    SIGGEN65_SK,
                    SIGGEN65_PK,
                    SIGGEN65_MESSAGE,
                    SIGGEN65_CONTEXT,
                    SIGGEN65_SIGNATURE,
                ],
            ),
            (
                SignatureAlgorithm::MlDsa87,
                [
                    SIGGEN_SK,
                    SIGGEN_PK,
                    SIGGEN_MESSAGE,
                    SIGGEN_CONTEXT,
                    SIGGEN_SIGNATURE,
                ],
            ),
        ];
        for (alg, [sk, pk, msg, ctx, sig]) in cases {
            let key = expanded_key(alg, sk, pk);
            let zero = Zeroizing::new([0u8; SIGNING_RANDOMNESS_SIZE]);
            let s = sign_with_randomness(&key, &hex(msg), &hex(ctx), &zero).unwrap();
            assert_eq!(s.as_bytes(), hex(sig), "{alg:?}");
            assert_eq!(verify(&key.vk, &hex(msg), &hex(ctx), &s), Ok(()));
        }
    }
}
