//! ML-DSA-65 known-answer tests through the public signing API.
//!
//! These tests pin the verifying key and the signature produced from fixed
//! RNG inputs. They were captured on `libcrux-ml-dsa` 0.0.9 and must keep
//! passing, unmodified in their expected values, on every later version: a
//! failure means the key or signature encoding, the signing context, or the
//! RNG consumption order changed.

use latticeshield_crypto::{generate_keypair, sign, verify, Signature, VerifyingKey};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

const KEYGEN_SEED: [u8; 32] = [0x42; 32];
const SIGNING_RANDOMNESS: [u8; 32] = [0x17; 32];
const MESSAGE: &[u8] = b"latticeshield ml-dsa-65 known answer";

const EXPECTED_VK_SHA256: &str = "2f40048b7202cf1d33e0af88f0695e076d00fea5be3d201d667021afe09c23c1";
const EXPECTED_SIG_SHA256: &str =
    "12390081ddec160cd56a05abaf1fab5d430dedd8f333595277125ff563349d70";

/// Test-only RNG that returns a fixed byte script and panics when exhausted.
///
/// Never use outside tests: its output is public.
struct ScriptedRng {
    script: Vec<u8>,
    pos: usize,
}

impl ScriptedRng {
    fn new(script: &[u8]) -> Self {
        Self {
            script: script.to_vec(),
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

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn fixed_keypair() -> (latticeshield_crypto::SigningKey, VerifyingKey) {
    let mut rng = ScriptedRng::new(&KEYGEN_SEED);
    let kp = generate_keypair(&mut rng);
    assert_eq!(rng.remaining(), 0, "key generation must consume the seed");
    kp
}

fn fixed_signature() -> Signature {
    let (sk, _vk) = fixed_keypair();
    let mut rng = ScriptedRng::new(&SIGNING_RANDOMNESS);
    let sig = sign(&sk, MESSAGE, &mut rng).expect("signing must succeed");
    assert_eq!(rng.remaining(), 0, "signing must consume the randomness");
    sig
}

#[test]
fn mldsa65_keypair_from_fixed_seed_matches_pinned_verifying_key() {
    let (_sk, vk) = fixed_keypair();
    assert_eq!(sha256_hex(vk.to_bytes()), EXPECTED_VK_SHA256);
}

#[test]
fn mldsa65_signature_with_fixed_randomness_matches_pinned_digest() {
    let sig = fixed_signature();
    assert_eq!(sha256_hex(sig.to_bytes()), EXPECTED_SIG_SHA256);
}

#[test]
fn mldsa65_pinned_signature_verifies() {
    let (_sk, vk) = fixed_keypair();
    let sig = fixed_signature();
    let vk = VerifyingKey::from_bytes(vk.to_bytes()).expect("verifying key length");
    let sig = Signature::from_bytes(sig.to_bytes()).expect("signature length");
    assert!(verify(&vk, MESSAGE, &sig).is_ok());
}
