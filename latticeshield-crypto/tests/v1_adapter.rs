//! Temporary v2 -> v1 key adapter (T4.3b). TODO(T4.3e): remove with protocol v1.

use latticeshield_crypto::handshake::{
    client_respond, parse_server_hello_signed, serialize_client_response_signed, ServerHandshake,
    SERVER_HELLO_LEN,
};
use latticeshield_crypto::sig;
use latticeshield_crypto::signing::{
    self, generate_keypair, v1_signing_key, v1_verifying_key, V1KeyError,
};
use latticeshield_crypto::suite::SignatureAlgorithm;
use rand_core::{CryptoRng, OsRng, RngCore};

const MSG: &[u8] = b"v1 adapter message";

fn v1_pair_from_v2(alg: SignatureAlgorithm) -> (signing::SigningKey, signing::VerifyingKey) {
    let (sk, vk) = sig::generate(alg, &mut OsRng);
    (v1_signing_key(&sk).unwrap(), v1_verifying_key(&vk).unwrap())
}

#[test]
fn converted_pair_signs_and_verifies_with_v1() {
    let (sk2, vk2) = sig::generate(SignatureAlgorithm::MlDsa65, &mut OsRng);
    let sk = v1_signing_key(&sk2).unwrap();
    let vk = v1_verifying_key(&vk2).unwrap();
    assert_eq!(&vk.to_bytes()[..], vk2.as_bytes());
    let s = signing::sign(&sk, MSG, &mut OsRng).unwrap();
    signing::verify(&vk, MSG, &s).unwrap();
}

#[test]
fn full_v1_handshake_with_converted_server_and_client_identities() {
    let (server_sk, server_vk) = v1_pair_from_v2(SignatureAlgorithm::MlDsa65);
    let (client_sk, client_vk) = v1_pair_from_v2(SignatureAlgorithm::MlDsa65);
    let mut rng = OsRng;

    let server = ServerHandshake::new(&mut rng);
    let signed = server
        .server_hello_signed_bytes(&server_sk, &mut rng)
        .unwrap();
    let hello = parse_server_hello_signed(&signed, &server_vk).unwrap();
    let (resp, client_key) = client_respond(&hello, &mut rng).unwrap();
    let sh_raw: &[u8; SERVER_HELLO_LEN] = signed[..SERVER_HELLO_LEN].try_into().unwrap();
    let wire = serialize_client_response_signed(&resp, &client_sk, sh_raw, &mut rng).unwrap();
    let server_key = server.complete_from_wire_signed(&wire, &client_vk).unwrap();
    assert_eq!(client_key.as_bytes(), server_key.as_bytes());
}

/// Yields a fixed 32-byte seed, so v1 `generate_keypair` (which reads exactly the
/// seed from its RNG) is reproducible; v1 has no public seeded constructor.
struct FixedSeed([u8; 32]);
impl RngCore for FixedSeed {
    fn next_u32(&mut self) -> u32 {
        unimplemented!()
    }
    fn next_u64(&mut self) -> u64 {
        unimplemented!()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.copy_from_slice(&self.0[..dest.len()]);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for FixedSeed {}

#[test]
fn fixed_seed_matches_v1_key_generation() {
    let seed = [7u8; 32];
    let sk2 = sig::SigningKey::from_seed(SignatureAlgorithm::MlDsa65, &seed).unwrap();
    let a = v1_signing_key(&sk2).unwrap();
    let b = v1_signing_key(&sk2).unwrap();
    let (v1_sk, v1_vk) = generate_keypair(&mut FixedSeed(seed));
    assert_eq!(a.to_bytes(), b.to_bytes());
    assert_eq!(a.to_bytes(), v1_sk.to_bytes());
    assert_eq!(
        v1_verifying_key(&sk2.verifying_key()).unwrap().to_bytes(),
        v1_vk.to_bytes()
    );
}

#[test]
fn ml_dsa_87_keys_are_refused() {
    let (sk, vk) = sig::generate(SignatureAlgorithm::MlDsa87, &mut OsRng);
    let msg = "this build still speaks protocol v1, which needs an ML-DSA-65 key";
    let e = v1_signing_key(&sk).unwrap_err();
    assert!(matches!(e, V1KeyError::NeedsMlDsa65));
    assert_eq!(e.to_string(), msg);
    let e = v1_verifying_key(&vk).unwrap_err();
    assert!(matches!(e, V1KeyError::NeedsMlDsa65));
    assert_eq!(e.to_string(), msg);
}

#[test]
fn key_from_other_seed_does_not_verify() {
    let a = sig::SigningKey::from_seed(SignatureAlgorithm::MlDsa65, &[1u8; 32]).unwrap();
    let b = sig::SigningKey::from_seed(SignatureAlgorithm::MlDsa65, &[2u8; 32]).unwrap();
    let s = signing::sign(&v1_signing_key(&a).unwrap(), MSG, &mut OsRng).unwrap();
    let vk_b = v1_verifying_key(&b.verifying_key()).unwrap();
    assert!(signing::verify(&vk_b, MSG, &s).is_err());
}
