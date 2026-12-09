//! Protocol v2 combiner and key schedule (L21).
//!
//! `ikm = ss_ecdh || ss_mlkem || ct_mlkem || ecdh_pk_client || ecdh_pk_server || mlkem_ek`,
//! `prk = HKDF-Extract(salt = client_nonce || server_nonce, ikm)` and, per key,
//! `HKDF-Expand(prk, "latticeshield-v2 " || label || suite_id (u16 BE) || th, len)`
//! with labels `c2s traffic`, `s2c traffic`, `client auth` (32 bytes, AES-256-GCM)
//! and `confirm` (hash length). The confirmation MAC is `HMAC(confirm key, th)`.
//! The client-auth key encrypts one message (M3) with a nonce of 12 zero bytes.
//! Each [`KeySchedule`] hands it out once ([`KeySchedule::take_client_auth_key`])
//! and [`ClientAuthKey::seal`] / [`ClientAuthKey::open`] consume it, so one
//! derived key value seals or opens once. [`KeySchedule::derive`] is
//! deterministic, though: deriving again from the same inputs yields the same key,
//! and the handshake relies on fresh nonces and shares per session, not on this
//! type, to never seal two messages under one key. The hash is the suite's; every input
//! length comes from the suite registry.
//!
//! Wiping: the combiner output, the traffic keys and the confirmation key are
//! zeroized on drop. Two intermediate states are not: the HKDF state holding the
//! prk (`hkdf` 0.12) and the HMAC state keyed with the confirmation key while a
//! MAC is computed or verified (`hmac` 0.12), and the AES key schedule built from
//! the client-auth key (`aes-gcm` 0.10 without its `zeroize` feature). These
//! copies stay in freed memory until it is reused.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::hmac::{Hmac, Mac};
use hkdf::Hkdf;
use sha2::{Sha256, Sha384};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::suite::{HashAlgorithm, SuiteId};

pub const NONCE_LEN: usize = 32;
pub const TRAFFIC_KEY_LEN: usize = 32;
/// AES-256-GCM tag appended to the client-auth ciphertext.
pub const CLIENT_AUTH_TAG_LEN: usize = 16;

const PROTOCOL_LABEL: &[u8] = b"latticeshield-v2 ";
const LABEL_C2S: &[u8] = b"c2s traffic";
const LABEL_S2C: &[u8] = b"s2c traffic";
const LABEL_CONFIRM: &[u8] = b"confirm";
const LABEL_CLIENT_AUTH: &[u8] = b"client auth";

/// Input named in a [`ScheduleError::WrongLength`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    EcdhSharedSecret,
    KemSharedSecret,
    KemCiphertext,
    ClientEcdhPublicKey,
    ServerEcdhPublicKey,
    KemEncapsulationKey,
    TranscriptHash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum ScheduleError {
    #[error("{field:?} is {actual} bytes, expected {expected}")]
    WrongLength {
        field: Field,
        expected: usize,
        actual: usize,
    },
    #[error("confirmation MAC rejected")]
    ConfirmationFailed,
    #[error("client authentication message does not decrypt")]
    ClientAuthDecryptionFailed,
}

/// Combiner inputs. Named fields, so two inputs of equal length (the two ECDH
/// public keys) cannot be swapped by position.
#[derive(Clone, Copy)]
pub struct CombinerInput<'a> {
    pub ecdh_shared_secret: &'a [u8],
    pub kem_shared_secret: &'a [u8],
    pub kem_ciphertext: &'a [u8],
    pub client_ecdh_public: &'a [u8],
    pub server_ecdh_public: &'a [u8],
    pub kem_encapsulation_key: &'a [u8],
}

fn check_len(field: Field, expected: usize, bytes: &[u8]) -> Result<(), ScheduleError> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(ScheduleError::WrongLength {
            field,
            expected,
            actual: bytes.len(),
        })
    }
}

/// Checks every length against the registry and returns the L21 `ikm`.
pub fn combine(
    suite: SuiteId,
    input: &CombinerInput<'_>,
) -> Result<Zeroizing<Vec<u8>>, ScheduleError> {
    let p = suite.params();
    let parts = [
        (
            Field::EcdhSharedSecret,
            p.ecdh_shared_secret_len,
            input.ecdh_shared_secret,
        ),
        (
            Field::KemSharedSecret,
            p.kem_shared_secret_len,
            input.kem_shared_secret,
        ),
        (
            Field::KemCiphertext,
            p.kem_ciphertext_len,
            input.kem_ciphertext,
        ),
        (
            Field::ClientEcdhPublicKey,
            p.ecdh_public_key_len,
            input.client_ecdh_public,
        ),
        (
            Field::ServerEcdhPublicKey,
            p.ecdh_public_key_len,
            input.server_ecdh_public,
        ),
        (
            Field::KemEncapsulationKey,
            p.kem_encapsulation_key_len,
            input.kem_encapsulation_key,
        ),
    ];
    let mut ikm = Zeroizing::new(Vec::with_capacity(parts.iter().map(|x| x.1).sum()));
    for (field, len, bytes) in parts {
        check_len(field, len, bytes)?;
        ikm.extend_from_slice(bytes);
    }
    Ok(ikm)
}

fn check_transcript(suite: SuiteId, th: &[u8]) -> Result<(), ScheduleError> {
    check_len(Field::TranscriptHash, suite.params().hash_output_len, th)
}

/// HKDF state after Extract, for the suite hash. It holds the prk and is not
/// wiped on drop: `hkdf` 0.12 has no zeroize.
enum Prk {
    Sha256(Hkdf<Sha256>),
    Sha384(Hkdf<Sha384>),
}

impl Prk {
    fn extract(hash: HashAlgorithm, salt: &[u8], ikm: &[u8]) -> Self {
        match hash {
            HashAlgorithm::Sha256 => Self::Sha256(Hkdf::new(Some(salt), ikm)),
            HashAlgorithm::Sha384 => Self::Sha384(Hkdf::new(Some(salt), ikm)),
        }
    }

    /// `out.len()` is at most 48 here, far below the 255 * HashLen limit.
    fn expand(&self, info: &[&[u8]], out: &mut [u8]) {
        match self {
            Self::Sha256(h) => h.expand_multi_info(info, out),
            Self::Sha384(h) => h.expand_multi_info(info, out),
        }
        .expect("HKDF output length within limit");
    }
}

/// Keyed HMAC state over `th`; HMAC accepts any key length. The state holds
/// the key and is not wiped on drop: `hmac` 0.12 has no zeroize.
macro_rules! hmac {
    ($h:ty, $key:expr, $th:expr) => {
        Hmac::<$h>::new_from_slice($key)
            .expect("HMAC accepts any key length")
            .chain_update($th)
    };
}

/// AES-256-GCM traffic key for one direction. Zeroized on drop, no Clone.
pub struct TrafficKey(Zeroizing<[u8; TRAFFIC_KEY_LEN]>);

impl TrafficKey {
    pub fn as_bytes(&self) -> &[u8; TRAFFIC_KEY_LEN] {
        &self.0
    }
}

/// Single-use AES-256-GCM key for the ClientAuth message. Zeroized on drop, no
/// Clone; sealing or opening consumes it.
pub struct ClientAuthKey(Zeroizing<[u8; TRAFFIC_KEY_LEN]>);

impl ClientAuthKey {
    pub fn as_bytes(&self) -> &[u8; TRAFFIC_KEY_LEN] {
        &self.0
    }

    fn cipher(&self) -> Aes256Gcm {
        <Aes256Gcm as aes_gcm::KeyInit>::new(self.0.as_ref().into())
    }

    /// `plaintext` encrypted with the zero nonce and `aad`, then the 16-byte tag.
    pub fn seal(self, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let msg = Payload {
            msg: plaintext,
            aad,
        };
        self.cipher()
            .encrypt(&Nonce::default(), msg)
            .expect("AES-GCM accepts a message of this size")
    }

    /// Decrypts and authenticates what [`ClientAuthKey::seal`] produced.
    pub fn open(self, aad: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, ScheduleError> {
        let msg = Payload {
            msg: ciphertext,
            aad,
        };
        self.cipher()
            .decrypt(&Nonce::default(), msg)
            .map(Zeroizing::new)
            .map_err(|_| ScheduleError::ClientAuthDecryptionFailed)
    }
}

/// HMAC key for the confirmation MAC (suite hash length). This buffer is zeroized
/// on drop, no Clone; the HMAC state built from it in [`ConfirmationKey::mac`] and
/// [`ConfirmationKey::verify`] is not (see the module note).
pub struct ConfirmationKey {
    suite: SuiteId,
    key: Zeroizing<Vec<u8>>,
}

impl ConfirmationKey {
    pub fn as_bytes(&self) -> &[u8] {
        &self.key
    }

    /// `HMAC(confirmation key, th)` with the suite hash, full length.
    pub fn mac(&self, th: &[u8]) -> Result<Vec<u8>, ScheduleError> {
        check_transcript(self.suite, th)?;
        Ok(match self.suite.params().hash {
            HashAlgorithm::Sha256 => hmac!(Sha256, &self.key, th)
                .finalize()
                .into_bytes()
                .to_vec(),
            HashAlgorithm::Sha384 => hmac!(Sha384, &self.key, th)
                .finalize()
                .into_bytes()
                .to_vec(),
        })
    }

    /// Constant-time check of a full-length MAC; truncated MACs are rejected.
    pub fn verify(&self, th: &[u8], mac: &[u8]) -> Result<(), ScheduleError> {
        check_transcript(self.suite, th)?;
        match self.suite.params().hash {
            HashAlgorithm::Sha256 => hmac!(Sha256, &self.key, th).verify_slice(mac),
            HashAlgorithm::Sha384 => hmac!(Sha384, &self.key, th).verify_slice(mac),
        }
        .map_err(|_| ScheduleError::ConfirmationFailed)
    }
}

/// The keys of L21 and the client-auth key (L46).
pub struct KeySchedule {
    c2s: TrafficKey,
    s2c: TrafficKey,
    confirm: ConfirmationKey,
    client_auth: Option<ClientAuthKey>,
}

impl KeySchedule {
    /// Combiner, then Extract with `client_nonce || server_nonce`, then Expand
    /// per label. `th` is the transcript hash (suite hash length).
    pub fn derive(
        suite: SuiteId,
        input: &CombinerInput<'_>,
        client_nonce: &[u8; NONCE_LEN],
        server_nonce: &[u8; NONCE_LEN],
        th: &[u8],
    ) -> Result<Self, ScheduleError> {
        let ikm = combine(suite, input)?;
        check_transcript(suite, th)?;
        let salt = [client_nonce.as_slice(), server_nonce.as_slice()].concat();
        let prk = Prk::extract(suite.params().hash, &salt, &ikm);
        let id = suite.to_wire_bytes();
        let info = |label| [PROTOCOL_LABEL, label, &id[..], th];
        let traffic = |label| {
            let mut key = Zeroizing::new([0u8; TRAFFIC_KEY_LEN]);
            prk.expand(&info(label), key.as_mut());
            TrafficKey(key)
        };
        let mut confirm = Zeroizing::new(vec![0u8; suite.params().hash_output_len]);
        prk.expand(&info(LABEL_CONFIRM), &mut confirm);
        Ok(Self {
            client_auth: Some(ClientAuthKey(traffic(LABEL_CLIENT_AUTH).0)),
            c2s: traffic(LABEL_C2S),
            s2c: traffic(LABEL_S2C),
            confirm: ConfirmationKey {
                suite,
                key: confirm,
            },
        })
    }

    pub fn client_to_server(&self) -> &TrafficKey {
        &self.c2s
    }

    pub fn server_to_client(&self) -> &TrafficKey {
        &self.s2c
    }

    pub fn confirmation(&self) -> &ConfirmationKey {
        &self.confirm
    }

    /// The client-auth key on the first call, `None` afterwards.
    pub fn take_client_auth_key(&mut self) -> Option<ClientAuthKey> {
        self.client_auth.take()
    }

    /// `(c2s, s2c)`, dropping (and wiping) the confirmation key.
    pub fn into_traffic_keys(self) -> (TrafficKey, TrafficKey) {
        (self.c2s, self.s2c)
    }
}

macro_rules! redacted_debug {
    ($($t:ty),*) => {$(
        impl std::fmt::Debug for $t {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($t), "([REDACTED])"))
            }
        }
    )*};
}
redacted_debug!(TrafficKey, ConfirmationKey, ClientAuthKey, KeySchedule);

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn okm(hash: HashAlgorithm) -> Vec<u8> {
        // RFC 5869 A.1 inputs.
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let mut out = vec![0u8; 42];
        Prk::extract(hash, &salt, &[0x0b; 22]).expand(&[&info[..5], &info[5..]], &mut out);
        out
    }

    #[test]
    fn rfc5869_test_case_1_sha256() {
        assert_eq!(
            okm(HashAlgorithm::Sha256),
            hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
        );
    }

    #[test]
    fn hkdf_sha384_over_rfc5869_case_1_inputs() {
        // No published HKDF-SHA384 vector offline: value from Python 3 hashlib/hmac
        // (RFC 5869 written out), independent of this crate.
        assert_eq!(
            okm(HashAlgorithm::Sha384),
            hex("9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f748b6457763e4f0204fc5")
        );
    }

    /// The `prk` of tests/vectors/v2_key_schedule.json: equal to HKDF-Extract over
    /// the vector inputs, and the HKDF state built by [`Prk::extract`] expands
    /// exactly like one built from that published prk.
    #[test]
    fn vector_prk_matches_extract() {
        const VECTORS: &str = include_str!("../tests/vectors/v2_key_schedule.json");
        let suites: Vec<&str> = VECTORS.split("\"suite_id\": \"").skip(1).collect();
        assert_eq!(suites.len(), 2);
        for v in suites {
            let get = |name: &str| {
                let needle = format!("\"{name}\": \"");
                let start = v.find(&needle).unwrap() + needle.len();
                hex(&v[start..start + v[start..].find('"').unwrap()])
            };
            let suite = SuiteId::from_wire_id(u16::from_str_radix(&v[..4], 16).unwrap()).unwrap();
            let f = [
                "ecdh_shared_secret",
                "kem_shared_secret",
                "kem_ciphertext",
                "client_ecdh_public",
                "server_ecdh_public",
                "kem_encapsulation_key",
            ]
            .map(get);
            let input = CombinerInput {
                ecdh_shared_secret: &f[0],
                kem_shared_secret: &f[1],
                kem_ciphertext: &f[2],
                client_ecdh_public: &f[3],
                server_ecdh_public: &f[4],
                kem_encapsulation_key: &f[5],
            };
            let ikm = combine(suite, &input).unwrap();
            let salt = [get("client_nonce"), get("server_nonce")].concat();
            let prk = get("prk");
            let hash = suite.params().hash;
            assert_eq!(prk.len(), suite.params().hash_output_len);
            let (extracted, published) = match hash {
                HashAlgorithm::Sha256 => (
                    Hkdf::<Sha256>::extract(Some(&salt), &ikm).0.to_vec(),
                    Prk::Sha256(Hkdf::from_prk(&prk).unwrap()),
                ),
                HashAlgorithm::Sha384 => (
                    Hkdf::<Sha384>::extract(Some(&salt), &ikm).0.to_vec(),
                    Prk::Sha384(Hkdf::from_prk(&prk).unwrap()),
                ),
            };
            assert_eq!(extracted, prk, "{suite:?}");
            let info: [&[u8]; 2] = [b"latticeshield-v2 ", b"prk check"];
            let (mut a, mut b) = ([0u8; 48], [0u8; 48]);
            Prk::extract(hash, &salt, &ikm).expand(&info, &mut a);
            published.expand(&info, &mut b);
            assert_eq!(a, b, "{suite:?}");
        }
    }
}
