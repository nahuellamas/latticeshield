//! Protocol v2 signatures (ML-DSA-65 and ML-DSA-87) through the public `sig` API.

use latticeshield_crypto::sig::{
    generate, sign, verify, SigError, Signature, SigningKey, VerifyingKey,
    BRIDGE_HEARTBEAT_CONTEXT, BRIDGE_REGISTER_CONTEXT, CLIENT_AUTH_CONTEXT, CLOUD_COMMAND_CONTEXT,
    CLOUD_REGISTER_CONTEXT, MAX_CONTEXT_LEN, RELEASE_CONTEXT, SEED_LEN, SERVER_HELLO_CONTEXT,
};
use latticeshield_crypto::suite::{SignatureAlgorithm, SuiteId};
use rand_core::{CryptoRng, OsRng, RngCore};
use sha2::{Digest, Sha256};

const ALGS: [SignatureAlgorithm; 2] = [SignatureAlgorithm::MlDsa65, SignatureAlgorithm::MlDsa87];
const MSG: &[u8] = b"latticeshield v2 transcript hash";

/// Test-only RNG that returns a fixed byte script and panics when exhausted.
struct ScriptedRng {
    script: Vec<u8>,
    pos: usize,
}

impl ScriptedRng {
    fn new(chunks: &[&[u8]]) -> Self {
        Self {
            script: chunks.concat(),
            pos: 0,
        }
    }

    fn remaining(&self) -> usize {
        self.script.len() - self.pos
    }
}

impl RngCore for ScriptedRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let end = self.pos + dest.len();
        assert!(end <= self.script.len(), "scripted RNG exhausted");
        dest.copy_from_slice(&self.script[self.pos..end]);
        self.pos = end;
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for ScriptedRng {}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn params(alg: SignatureAlgorithm) -> &'static latticeshield_crypto::suite::SuiteParams {
    SuiteId::ALL
        .iter()
        .map(|s| s.params())
        .find(|p| p.signature == alg)
        .unwrap()
}

#[test]
fn context_strings_are_the_l21_values() {
    assert_eq!(SERVER_HELLO_CONTEXT, b"latticeshield-v2-server-hello");
    assert_eq!(CLIENT_AUTH_CONTEXT, b"latticeshield-v2-client-auth");
    assert_eq!(CLOUD_COMMAND_CONTEXT, b"latticeshield-v2-cloud-command");
    assert_eq!(MAX_CONTEXT_LEN, 255);
}

/// Every message type of the control plane has its own context: a signature made
/// for one verifies under no other.
#[test]
fn control_plane_contexts_are_separate_from_each_other() {
    let contexts = [
        (
            BRIDGE_REGISTER_CONTEXT,
            &b"latticeshield-v2-bridge-register"[..],
        ),
        (CLOUD_REGISTER_CONTEXT, b"latticeshield-v2-cloud-register"),
        (
            BRIDGE_HEARTBEAT_CONTEXT,
            b"latticeshield-v2-bridge-heartbeat",
        ),
        (CLOUD_COMMAND_CONTEXT, b"latticeshield-v2-cloud-command"),
    ];
    for alg in ALGS {
        let (sk, vk) = generate(alg, &mut OsRng);
        for (ctx, text) in contexts {
            assert_eq!(ctx, text);
            let sig = sign(&sk, MSG, ctx, &mut OsRng).unwrap();
            for (other, _) in contexts {
                let expected = if other == ctx {
                    Ok(())
                } else {
                    Err(SigError::InvalidSignature)
                };
                assert_eq!(verify(&vk, MSG, other, &sig), expected, "{alg:?}");
            }
        }
    }
}

#[test]
fn real_sizes_equal_the_registry() {
    for alg in ALGS {
        let (sk, vk) = generate(alg, &mut OsRng);
        let sig = sign(&sk, MSG, SERVER_HELLO_CONTEXT, &mut OsRng).unwrap();
        assert_eq!(
            vk.as_bytes().len(),
            params(alg).verifying_key_len,
            "{alg:?}"
        );
        assert_eq!(sig.as_bytes().len(), params(alg).signature_len, "{alg:?}");
        assert_eq!(sk.seed().len(), SEED_LEN, "{alg:?}");
        assert_eq!(
            (sk.algorithm(), vk.algorithm(), sig.algorithm()),
            (alg, alg, alg)
        );
    }
    assert_eq!(SEED_LEN, 32);
}

#[test]
fn round_trip_through_bytes_verifies_for_every_algorithm() {
    for alg in ALGS {
        let (sk, vk) = generate(alg, &mut OsRng);
        let sk = SigningKey::from_seed(alg, sk.seed()).unwrap();
        let vk = VerifyingKey::from_bytes(alg, vk.as_bytes()).unwrap();
        for ctx in [
            SERVER_HELLO_CONTEXT,
            CLIENT_AUTH_CONTEXT,
            CLOUD_COMMAND_CONTEXT,
            b"",
        ] {
            let sig = sign(&sk, MSG, ctx, &mut OsRng).unwrap();
            let sig = Signature::from_bytes(alg, sig.as_bytes()).unwrap();
            assert_eq!(verify(&vk, MSG, ctx, &sig), Ok(()), "{alg:?}");
        }
    }
}

#[test]
fn wrong_context_tampering_and_wrong_key_are_rejected() {
    for alg in ALGS {
        let (sk, vk) = generate(alg, &mut OsRng);
        let (_, other_vk) = generate(alg, &mut OsRng);
        let sig = sign(&sk, MSG, SERVER_HELLO_CONTEXT, &mut OsRng).unwrap();
        let bad = Err(SigError::InvalidSignature);

        assert_eq!(verify(&vk, MSG, CLIENT_AUTH_CONTEXT, &sig), bad);
        assert_eq!(verify(&vk, MSG, b"", &sig), bad);
        assert_eq!(
            verify(
                &vk,
                b"latticeshield v2 transcript hasH",
                SERVER_HELLO_CONTEXT,
                &sig
            ),
            bad
        );
        assert_eq!(verify(&other_vk, MSG, SERVER_HELLO_CONTEXT, &sig), bad);

        let mut raw = sig.as_bytes().to_vec();
        raw[10] ^= 0x01;
        let tampered = Signature::from_bytes(alg, &raw).unwrap();
        assert_eq!(verify(&vk, MSG, SERVER_HELLO_CONTEXT, &tampered), bad);
        // The untampered signature still verifies.
        assert_eq!(verify(&vk, MSG, SERVER_HELLO_CONTEXT, &sig), Ok(()));
    }
}

/// A release signature verifies under no other role, and no other role's
/// signature verifies as a release signature.
#[test]
fn release_context_is_separate_from_every_other_role() {
    assert_eq!(RELEASE_CONTEXT, b"latticeshield-v2-release");
    let bad = Err(SigError::InvalidSignature);
    for alg in ALGS {
        let (sk, vk) = generate(alg, &mut OsRng);
        let release = sign(&sk, MSG, RELEASE_CONTEXT, &mut OsRng).unwrap();
        assert_eq!(verify(&vk, MSG, RELEASE_CONTEXT, &release), Ok(()));
        for ctx in [
            SERVER_HELLO_CONTEXT,
            CLIENT_AUTH_CONTEXT,
            CLOUD_COMMAND_CONTEXT,
            BRIDGE_HEARTBEAT_CONTEXT,
            BRIDGE_REGISTER_CONTEXT,
            CLOUD_REGISTER_CONTEXT,
            b"",
        ] {
            assert_eq!(verify(&vk, MSG, ctx, &release), bad, "{alg:?} {ctx:?}");
            let other = sign(&sk, MSG, ctx, &mut OsRng).unwrap();
            assert_eq!(verify(&vk, MSG, ctx, &other), Ok(()), "{alg:?} {ctx:?}");
            assert_eq!(
                verify(&vk, MSG, RELEASE_CONTEXT, &other),
                bad,
                "{alg:?} {ctx:?}"
            );
        }
    }
}

#[test]
fn cross_algorithm_inputs_are_rejected() {
    let (sk65, vk65) = generate(SignatureAlgorithm::MlDsa65, &mut OsRng);
    let (sk87, vk87) = generate(SignatureAlgorithm::MlDsa87, &mut OsRng);
    let sig65 = sign(&sk65, MSG, SERVER_HELLO_CONTEXT, &mut OsRng).unwrap();
    let sig87 = sign(&sk87, MSG, SERVER_HELLO_CONTEXT, &mut OsRng).unwrap();
    assert_eq!(
        verify(&vk87, MSG, SERVER_HELLO_CONTEXT, &sig65),
        Err(SigError::AlgorithmMismatch)
    );
    assert_eq!(
        verify(&vk65, MSG, SERVER_HELLO_CONTEXT, &sig87),
        Err(SigError::AlgorithmMismatch)
    );
    // Bytes of one algorithm never parse as the other.
    let len = |e: usize, a: usize| {
        Err(SigError::WrongLength {
            expected: e,
            actual: a,
        })
    };
    let (s65, s87) = (3309, 4627);
    assert_eq!(
        Signature::from_bytes(SignatureAlgorithm::MlDsa87, sig65.as_bytes()).map(|_| ()),
        len(s87, s65)
    );
    assert_eq!(
        Signature::from_bytes(SignatureAlgorithm::MlDsa65, sig87.as_bytes()).map(|_| ()),
        len(s65, s87)
    );
    assert_eq!(
        VerifyingKey::from_bytes(SignatureAlgorithm::MlDsa65, vk87.as_bytes()).map(|_| ()),
        len(1952, 2592)
    );
    assert_eq!(
        VerifyingKey::from_bytes(SignatureAlgorithm::MlDsa87, vk65.as_bytes()).map(|_| ()),
        len(2592, 1952)
    );
    // A seed is 32 bytes for both algorithms; the old expanded lengths are refused.
    for alg in ALGS {
        for n in [0, 31, 33, 4032, 4896] {
            assert_eq!(
                SigningKey::from_seed(alg, &vec![7u8; n]).map(|_| ()),
                len(32, n),
                "{alg:?} {n}"
            );
        }
    }
    // The same seed gives different keys under the two algorithms.
    let sk = SigningKey::from_seed(SignatureAlgorithm::MlDsa87, sk65.seed()).unwrap();
    assert_eq!(sk.algorithm(), SignatureAlgorithm::MlDsa87);
    assert_eq!(sk.verifying_key().algorithm(), SignatureAlgorithm::MlDsa87);
    assert_ne!(
        sk.verifying_key().as_bytes(),
        sk87.verifying_key().as_bytes()
    );
}

#[test]
fn context_longer_than_255_bytes_is_rejected() {
    let ctx_max = [0x61u8; 255];
    let ctx_long = [0x61u8; 256];
    for alg in ALGS {
        let (sk, vk) = generate(alg, &mut OsRng);
        let sig = sign(&sk, MSG, &ctx_max, &mut OsRng).unwrap();
        assert_eq!(verify(&vk, MSG, &ctx_max, &sig), Ok(()));
        assert_eq!(
            sign(&sk, MSG, &ctx_long, &mut OsRng).map(|_| ()),
            Err(SigError::ContextTooLong(256))
        );
        assert_eq!(
            verify(&vk, MSG, &ctx_long, &sig),
            Err(SigError::ContextTooLong(256))
        );
    }
}

#[test]
fn signing_key_rebuilt_from_its_seed_is_the_same_key() {
    for alg in ALGS {
        let (sk, vk) = generate(alg, &mut OsRng);
        assert_eq!(sk.verifying_key(), vk, "{alg:?}");
        let again = SigningKey::from_seed(alg, sk.seed()).unwrap();
        assert_eq!((again.algorithm(), again.seed()), (alg, sk.seed()));
        assert_eq!(again.verifying_key(), vk);
        let sig = sign(&again, MSG, SERVER_HELLO_CONTEXT, &mut OsRng).unwrap();
        assert_eq!(verify(&vk, MSG, SERVER_HELLO_CONTEXT, &sig), Ok(()));
    }
}

#[test]
fn generate_takes_the_seed_from_the_rng() {
    for alg in ALGS {
        let seed = [0x5au8; 32];
        let mut rng = ScriptedRng::new(&[&seed]);
        let (sk, vk) = generate(alg, &mut rng);
        assert_eq!(rng.remaining(), 0);
        assert_eq!(sk.seed(), &seed[..]);
        assert_eq!(
            SigningKey::from_seed(alg, &seed).unwrap().verifying_key(),
            vk
        );
    }
}

#[test]
fn one_bit_flip_in_any_signature_or_message_byte_is_rejected() {
    // Pins existing behaviour.
    for alg in ALGS {
        let (sk, vk) = generate(alg, &mut OsRng);
        let sig = sign(&sk, MSG, SERVER_HELLO_CONTEXT, &mut OsRng).unwrap();
        for i in 0..sig.as_bytes().len() {
            let mut raw = sig.as_bytes().to_vec();
            raw[i] ^= 1 << (i % 8);
            let bad = Signature::from_bytes(alg, &raw).unwrap();
            assert_eq!(
                verify(&vk, MSG, SERVER_HELLO_CONTEXT, &bad),
                Err(SigError::InvalidSignature),
                "{alg:?} signature byte {i}"
            );
        }
        for i in 0..MSG.len() {
            let mut msg = MSG.to_vec();
            msg[i] ^= 1 << (i % 8);
            assert_eq!(
                verify(&vk, &msg, SERVER_HELLO_CONTEXT, &sig),
                Err(SigError::InvalidSignature),
                "{alg:?} message byte {i}"
            );
        }
    }
}

#[test]
fn context_moved_into_the_message_does_not_verify_under_that_context() {
    // Pins existing behaviour: the context is domain separation, not a message prefix.
    for alg in ALGS {
        let (sk, vk) = generate(alg, &mut OsRng);
        let joined = [SERVER_HELLO_CONTEXT, MSG].concat();
        let sig = sign(&sk, &joined, b"", &mut OsRng).unwrap();
        assert_eq!(verify(&vk, &joined, b"", &sig), Ok(()));
        assert_eq!(
            verify(&vk, MSG, SERVER_HELLO_CONTEXT, &sig),
            Err(SigError::InvalidSignature)
        );
    }
}

#[test]
fn signing_is_hedged() {
    for alg in ALGS {
        let (sk, _) = generate(alg, &mut OsRng);
        let a = sign(&sk, MSG, SERVER_HELLO_CONTEXT, &mut OsRng).unwrap();
        let b = sign(&sk, MSG, SERVER_HELLO_CONTEXT, &mut OsRng).unwrap();
        assert_ne!(a.as_bytes(), b.as_bytes());
    }
}

/// The hedging randomness is exactly 32 bytes of the caller's RNG and the only
/// non-deterministic input. The digests are self-captured regression values for
/// these fixed inputs, not official vectors.
#[test]
fn signature_with_fixed_randomness_matches_the_pinned_digest() {
    for (alg, pinned) in [
        (
            SignatureAlgorithm::MlDsa65,
            "edbd09ed553c08fecd25fb85aa2e2a00175d838b989a970eaeb7be775b4e2afc",
        ),
        (
            SignatureAlgorithm::MlDsa87,
            "ea94b8acc8a64d5d395d6aeda04fcdf96765bade918b41e023b75a355c7c70c8",
        ),
    ] {
        let sk = SigningKey::from_seed(alg, &[0x42; 32]).unwrap();
        let sign_fixed = || {
            // Panics if signing asks for more than these 32 bytes.
            let mut rng = ScriptedRng::new(&[&[0x17; 32]]);
            let sig = sign(&sk, MSG, SERVER_HELLO_CONTEXT, &mut rng).unwrap();
            assert_eq!(rng.remaining(), 0, "{alg:?} must draw all 32 bytes");
            sig
        };
        let sig = sign_fixed();
        assert_eq!(sig.as_bytes(), sign_fixed().as_bytes(), "{alg:?}");
        assert_eq!(
            verify(&sk.verifying_key(), MSG, SERVER_HELLO_CONTEXT, &sig),
            Ok(()),
            "{alg:?}"
        );
        let digest: String = Sha256::digest(sig.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(digest, pinned, "{alg:?} signature bytes");
    }
}

#[test]
fn empty_message_signs_and_verifies_only_as_the_empty_message() {
    for alg in ALGS {
        let (sk, vk) = generate(alg, &mut OsRng);
        let sig = sign(&sk, b"", SERVER_HELLO_CONTEXT, &mut OsRng).unwrap();
        assert_eq!(
            verify(&vk, b"", SERVER_HELLO_CONTEXT, &sig),
            Ok(()),
            "{alg:?}"
        );
        assert_eq!(
            verify(&vk, MSG, SERVER_HELLO_CONTEXT, &sig),
            Err(SigError::InvalidSignature),
            "{alg:?}"
        );
    }
}

// ── ML-DSA-87 (FIPS 204, NIST ACVP) ──────────────────────────────────────────
//
// Source: NIST ACVP-Server, commit c719d09ba78c58c8a2083f0967c23fafb2e088bc
// keyGen: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json
//         (tgId 3, ML-DSA-87, tcId 51)
// sigGen: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json
//         (tgId 5, ML-DSA-87, deterministic, external interface, pure, tcId 65)
// sigVer: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json
//         (tgId 5, ML-DSA-87, external interface, pure, tcId 63 passes, tcId 66 "modified message" fails)

const MLDSA87: SignatureAlgorithm = SignatureAlgorithm::MlDsa87;

#[test]
fn acvp_mldsa87_keygen_vector() {
    let seed = hex(KEYGEN_SEED);
    let mut rng = ScriptedRng::new(&[&seed]);
    let (sk, vk) = generate(MLDSA87, &mut rng);
    assert_eq!(rng.remaining(), 0);
    assert_eq!(vk.as_bytes(), hex(KEYGEN_PK));
    assert_eq!(sk.seed()[..], seed);
    let from_seed = SigningKey::from_seed(MLDSA87, &seed).unwrap();
    assert_eq!(from_seed.verifying_key().as_bytes(), hex(KEYGEN_PK));
    // The expanded key (KEYGEN_SK) and the sigGen vector are checked in src/sig.rs unit tests.
}

#[test]
fn acvp_mldsa87_sigver_vectors() {
    let check = |pk: &str, msg: &str, ctx: &str, sig: &str| {
        let vk = VerifyingKey::from_bytes(MLDSA87, &hex(pk)).unwrap();
        let sig = Signature::from_bytes(MLDSA87, &hex(sig)).unwrap();
        verify(&vk, &hex(msg), &hex(ctx), &sig)
    };
    assert_eq!(
        check(
            SIGVER63_PK,
            SIGVER63_MESSAGE,
            SIGVER63_CONTEXT,
            SIGVER63_SIGNATURE
        ),
        Ok(())
    );
    assert_eq!(
        check(
            SIGVER66_PK,
            SIGVER66_MESSAGE,
            SIGVER66_CONTEXT,
            SIGVER66_SIGNATURE
        ),
        Err(SigError::InvalidSignature)
    );
}

// ── ML-DSA-65 (FIPS 204, NIST ACVP) ──────────────────────────────────────
//
// Same ACVP-Server commit and files as the ML-DSA-87 block above (internalProjection.json):
// keyGen tgId 2 tcId 26; sigGen tgId 3 (deterministic, external, pure) tcId 32;
// sigVer tgId 3 (external, pure): tcId 32 passes, tcId 33 "modified message" and
// tcId 40 "modified signature - hint" fail.

const MLDSA65: SignatureAlgorithm = SignatureAlgorithm::MlDsa65;

#[test]
fn acvp_mldsa65_keygen_vector() {
    let mut rng = ScriptedRng::new(&[&hex(KEYGEN65_SEED)]);
    let (sk, vk) = generate(MLDSA65, &mut rng);
    assert_eq!(rng.remaining(), 0);
    assert_eq!(vk.as_bytes(), hex(KEYGEN65_PK));
    assert_eq!(sk.seed()[..], hex(KEYGEN65_SEED));
    let from_seed = SigningKey::from_seed(MLDSA65, &hex(KEYGEN65_SEED)).unwrap();
    assert_eq!(from_seed.verifying_key().as_bytes(), hex(KEYGEN65_PK));
}

#[test]
fn acvp_mldsa65_sigver_vectors() {
    let check = |v: &[&str; 4]| {
        let vk = VerifyingKey::from_bytes(MLDSA65, &hex(v[0])).unwrap();
        let sig = Signature::from_bytes(MLDSA65, &hex(v[3])).unwrap();
        verify(&vk, &hex(v[1]), &hex(v[2]), &sig)
    };
    assert_eq!(check(&SIGVER65_32), Ok(()));
    assert_eq!(check(&SIGVER65_33), Err(SigError::InvalidSignature));
    assert_eq!(check(&SIGVER65_40), Err(SigError::InvalidSignature));
}

#[allow(dead_code)]
mod acvp {
    include!("vectors/acvp_mldsa.rs");
}
use acvp::*;
