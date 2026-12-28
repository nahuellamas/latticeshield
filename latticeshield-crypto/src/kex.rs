//! Protocol v2 key exchange building blocks (L21): per-suite ECDH and ML-KEM.
//!
//! The client generates an ECDH key and an ML-KEM key pair
//! ([`ClientKeyShare`]); the server answers with its own ECDH key and an
//! ML-KEM ciphertext ([`server_key_share`]). Both sides end with the same
//! [`KexSecrets`]. The algorithms always come from one [`SuiteId`], so one
//! suite's ECDH cannot be paired with another suite's KEM.
//!
//! Peer inputs are validated: exact lengths, P-384 points on the curve and
//! not the identity (uncompressed SEC1 only), X25519 results not all-zero,
//! ML-KEM encapsulation keys through the FIPS 203 section 7.2 check.

use ml_kem::{
    array::Array, Decapsulate, DecapsulationKey1024, DecapsulationKey768, Encapsulate,
    EncapsulationKey1024, EncapsulationKey768, Kem, KeyExport, MlKem1024, MlKem768, TryKeyInit,
};
use p384::elliptic_curve::Generate;
use rand_core::CryptoRngCore;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::suite::SuiteId;

/// Lets ml-kem and x25519-dalek (rand_core 0.10) draw randomness from the caller's
/// rand_core 0.6 CSPRNG. It only forwards bytes and adds no state: every byte comes
/// straight from the wrapped RNG, in the order requested.
struct ForwardRng<'a, R: CryptoRngCore + ?Sized>(&'a mut R);

impl<R: CryptoRngCore + ?Sized> rand_core_10::TryRng for ForwardRng<'_, R> {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.0.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.0.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.fill_bytes(dst);
        Ok(())
    }
}

impl<R: CryptoRngCore + ?Sized> rand_core_10::TryCryptoRng for ForwardRng<'_, R> {}

/// Peer input rejected by the key exchange. Messages never carry input bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum KexError {
    #[error("ECDH public key rejected")]
    InvalidEcdhPublicKey,
    #[error("ECDH shared secret rejected: non-contributory peer key")]
    NonContributoryEcdh,
    #[error("ML-KEM encapsulation key rejected (FIPS 203 check)")]
    InvalidEncapsulationKey,
    #[error("ML-KEM ciphertext rejected: wrong length")]
    InvalidCiphertext,
}

/// ECDH and ML-KEM shared secrets of one exchange, zeroized on drop.
pub struct KexSecrets {
    ecdh: Zeroizing<Vec<u8>>,
    kem: Zeroizing<Vec<u8>>,
}

impl KexSecrets {
    pub fn ecdh(&self) -> &[u8] {
        &self.ecdh
    }

    pub fn kem(&self) -> &[u8] {
        &self.kem
    }
}

impl std::fmt::Debug for KexSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KexSecrets([REDACTED])")
    }
}

/// Ephemeral ECDH secret; both backends zeroize the scalar on drop.
enum EcdhSecret {
    X25519(x25519_dalek::EphemeralSecret),
    P384(p384::ecdh::EphemeralSecret),
}

impl EcdhSecret {
    fn generate(suite: SuiteId, rng: &mut impl CryptoRngCore) -> Self {
        match suite {
            SuiteId::X25519MlKem768 => Self::X25519(
                x25519_dalek::EphemeralSecret::random_from_rng(&mut ForwardRng(rng)),
            ),
            SuiteId::P384MlKem1024 => Self::P384(p384::ecdh::EphemeralSecret::generate_from_rng(
                &mut ForwardRng(rng),
            )),
        }
    }

    fn public_key(&self) -> Vec<u8> {
        match self {
            Self::X25519(s) => x25519_dalek::PublicKey::from(s).as_bytes().to_vec(),
            Self::P384(s) => p384::Sec1Point::from(s.public_key()).as_bytes().to_vec(),
        }
    }

    fn diffie_hellman(self, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, KexError> {
        match self {
            Self::X25519(s) => {
                let peer: [u8; 32] = peer
                    .try_into()
                    .map_err(|_| KexError::InvalidEcdhPublicKey)?;
                let shared = s.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
                if !shared.was_contributory() {
                    return Err(KexError::NonContributoryEcdh);
                }
                Ok(Zeroizing::new(shared.as_bytes().to_vec()))
            }
            Self::P384(s) => {
                let peer = parse_p384_public_key(peer)?;
                let shared = s.diffie_hellman(&peer);
                Ok(Zeroizing::new(shared.raw_secret_bytes().to_vec()))
            }
        }
    }
}

/// Accepts only an uncompressed SEC1 point (0x04 || x || y, 97 bytes) that
/// lies on P-384 and is not the identity.
fn parse_p384_public_key(bytes: &[u8]) -> Result<p384::PublicKey, KexError> {
    if bytes.len() != SuiteId::P384MlKem1024.params().ecdh_public_key_len || bytes[0] != 0x04 {
        return Err(KexError::InvalidEcdhPublicKey);
    }
    p384::PublicKey::from_sec1_bytes(bytes).map_err(|_| KexError::InvalidEcdhPublicKey)
}

/// ML-KEM decapsulation key; zeroized on drop (ml-kem `zeroize` feature).
enum KemSecret {
    MlKem768(DecapsulationKey768),
    MlKem1024(DecapsulationKey1024),
}

impl KemSecret {
    /// Draws d then z (FIPS 203 ML-KEM.KeyGen); returns the encoded key too.
    fn generate(suite: SuiteId, rng: &mut impl CryptoRngCore) -> (Self, Vec<u8>) {
        match suite {
            SuiteId::X25519MlKem768 => {
                let (dk, ek) = MlKem768::generate_keypair_from_rng(&mut ForwardRng(rng));
                (Self::MlKem768(dk), ek.to_bytes().to_vec())
            }
            SuiteId::P384MlKem1024 => {
                let (dk, ek) = MlKem1024::generate_keypair_from_rng(&mut ForwardRng(rng));
                (Self::MlKem1024(dk), ek.to_bytes().to_vec())
            }
        }
    }

    /// Implicit rejection: a well-sized but forged ciphertext yields an
    /// unrelated secret, never an error.
    fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<Vec<u8>>, KexError> {
        let shared = match self {
            Self::MlKem768(dk) => {
                dk.decapsulate(&Array::try_from(ct).map_err(|_| KexError::InvalidCiphertext)?)
            }
            Self::MlKem1024(dk) => {
                dk.decapsulate(&Array::try_from(ct).map_err(|_| KexError::InvalidCiphertext)?)
            }
        };
        Ok(Zeroizing::new(Zeroizing::new(shared).to_vec()))
    }
}

/// Parsed peer encapsulation key, validated per FIPS 203 section 7.2.
enum KemPeer {
    MlKem768(EncapsulationKey768),
    MlKem1024(EncapsulationKey1024),
}

impl KemPeer {
    fn parse(suite: SuiteId, ek: &[u8]) -> Result<Self, KexError> {
        let invalid = |_| KexError::InvalidEncapsulationKey;
        Ok(match suite {
            SuiteId::X25519MlKem768 => {
                Self::MlKem768(EncapsulationKey768::new_from_slice(ek).map_err(invalid)?)
            }
            SuiteId::P384MlKem1024 => {
                Self::MlKem1024(EncapsulationKey1024::new_from_slice(ek).map_err(invalid)?)
            }
        })
    }

    /// Draws m (FIPS 203 ML-KEM.Encaps); returns (ciphertext, shared secret).
    fn encapsulate(&self, rng: &mut impl CryptoRngCore) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
        let (ct, shared) = match self {
            Self::MlKem768(ek) => {
                let (ct, k) = ek.encapsulate_with_rng(&mut ForwardRng(rng));
                (ct.to_vec(), Zeroizing::new(k))
            }
            Self::MlKem1024(ek) => {
                let (ct, k) = ek.encapsulate_with_rng(&mut ForwardRng(rng));
                (ct.to_vec(), Zeroizing::new(k))
            }
        };
        (ct, Zeroizing::new(shared.to_vec()))
    }
}

/// Client side: ephemeral ECDH key and ML-KEM key pair for one suite.
pub struct ClientKeyShare {
    suite: SuiteId,
    ecdh: EcdhSecret,
    kem: KemSecret,
    ecdh_public: Vec<u8>,
    encapsulation_key: Vec<u8>,
}

impl ClientKeyShare {
    /// Draws the ECDH secret first, then ML-KEM d and z.
    pub fn generate(suite: SuiteId, rng: &mut impl CryptoRngCore) -> Self {
        let ecdh = EcdhSecret::generate(suite, rng);
        let ecdh_public = ecdh.public_key();
        let (kem, encapsulation_key) = KemSecret::generate(suite, rng);
        Self {
            suite,
            ecdh,
            kem,
            ecdh_public,
            encapsulation_key,
        }
    }

    pub fn suite(&self) -> SuiteId {
        self.suite
    }

    pub fn ecdh_public_key(&self) -> &[u8] {
        &self.ecdh_public
    }

    pub fn encapsulation_key(&self) -> &[u8] {
        &self.encapsulation_key
    }

    /// Consumes the ephemeral secrets with the server's ECDH key and ciphertext.
    pub fn complete(
        self,
        server_ecdh_public: &[u8],
        ciphertext: &[u8],
    ) -> Result<KexSecrets, KexError> {
        let ecdh = self.ecdh.diffie_hellman(server_ecdh_public)?;
        let kem = self.kem.decapsulate(ciphertext)?;
        Ok(KexSecrets { ecdh, kem })
    }
}

/// Server side public answer: ECDH key and ML-KEM ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerKeyShare {
    suite: SuiteId,
    ecdh_public: Vec<u8>,
    ciphertext: Vec<u8>,
}

impl ServerKeyShare {
    pub fn suite(&self) -> SuiteId {
        self.suite
    }

    pub fn ecdh_public_key(&self) -> &[u8] {
        &self.ecdh_public
    }

    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
}

/// Server side: validates the client's encapsulation key, then draws its ECDH
/// secret and ML-KEM m, and derives both shared secrets.
pub fn server_key_share(
    suite: SuiteId,
    client_ecdh_public: &[u8],
    encapsulation_key: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<(ServerKeyShare, KexSecrets), KexError> {
    let peer_kem = KemPeer::parse(suite, encapsulation_key)?;
    let ecdh_secret = EcdhSecret::generate(suite, rng);
    let ecdh_public = ecdh_secret.public_key();
    let ecdh = ecdh_secret.diffie_hellman(client_ecdh_public)?;
    let (ciphertext, kem) = peer_kem.encapsulate(rng);
    Ok((
        ServerKeyShare {
            suite,
            ecdh_public,
            ciphertext,
        },
        KexSecrets { ecdh, kem },
    ))
}
