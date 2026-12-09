//! Test-only helpers for the encrypted ClientAuth (L46).
//!
//! [`ManualClient`] is built from the public `kex`, `wire` and `schedule` building
//! blocks so a test can obtain the client-auth key of a session and seal any
//! plaintext under it. It mirrors `ClientHandshake::start` for one suite (key
//! share first, then the client nonce, from the same RNG), so with an RNG in the
//! same state it sends the same M1 as the real client; it checks nothing in M2
//! beyond its structure.
#![allow(dead_code)]

use latticeshield_crypto::kex::ClientKeyShare;
use latticeshield_crypto::keyfile::fingerprint;
use latticeshield_crypto::schedule::{ClientAuthKey, CombinerInput, KeySchedule, NONCE_LEN};
use latticeshield_crypto::sig::{self, SigningKey, VerifyingKey};
use latticeshield_crypto::suite::SuiteId;
use latticeshield_crypto::wire::{
    client_auth_hash, client_auth_header, server_hello_signed_len, transcript_hash, ClientAuth,
    ClientHello, Offer, ServerHello, HEADER_LEN, KEY_ID_LEN,
};
use rand_core::CryptoRngCore;

pub struct ManualClient {
    share: ClientKeyShare,
    hello: ClientHello,
    pub m1: Vec<u8>,
}

impl ManualClient {
    pub fn start(suite: SuiteId, rng: &mut impl CryptoRngCore) -> Self {
        let share = ClientKeyShare::generate(suite, rng);
        let mut client_nonce = [0u8; NONCE_LEN];
        rng.fill_bytes(&mut client_nonce);
        let hello = ClientHello {
            client_nonce,
            offers: vec![Offer::Known {
                suite,
                ecdh_public: share.ecdh_public_key().to_vec(),
                kem_encapsulation_key: share.encapsulation_key().to_vec(),
            }],
        };
        let m1 = hello.encode().unwrap();
        Self { share, hello, m1 }
    }

    /// Transcript hash and client-auth key of the session that `m2` completes.
    pub fn complete(self, m2: &[u8]) -> (Vec<u8>, ClientAuthKey) {
        let h = ServerHello::decode(m2).unwrap();
        let kex = self
            .share
            .complete(&h.ecdh_public, &h.kem_ciphertext)
            .unwrap();
        let th = transcript_hash(&self.m1, &m2[..server_hello_signed_len(h.suite)]).unwrap();
        let (ecdh, ek) = self.hello.key_share(h.suite).unwrap();
        let input = CombinerInput {
            ecdh_shared_secret: kex.ecdh(),
            kem_shared_secret: kex.kem(),
            kem_ciphertext: &h.kem_ciphertext,
            client_ecdh_public: ecdh,
            server_ecdh_public: &h.ecdh_public,
            kem_encapsulation_key: ek,
        };
        let mut ks = KeySchedule::derive(
            h.suite,
            &input,
            &self.hello.client_nonce,
            &h.server_nonce,
            &th,
        )
        .unwrap();
        (th, ks.take_client_auth_key().unwrap())
    }
}

/// `(m1, m2, th, client-auth key)` of one session, as the test client sees it.
pub type Sealing = (Vec<u8>, Vec<u8>, Vec<u8>, ClientAuthKey);

/// M3 frame: `plaintext` sealed under `key` with AAD = M3 header || th.
pub fn seal_m3(suite: SuiteId, key: ClientAuthKey, th: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let aad = [&client_auth_header(suite)[..], th].concat();
    ClientAuth {
        suite,
        ciphertext: key.seal(&aad, plaintext),
    }
    .encode()
    .unwrap()
}

/// Plaintext of an M3 frame, `None` when it does not decrypt under `key`.
pub fn open_m3(key: ClientAuthKey, th: &[u8], m3: &[u8]) -> Option<Vec<u8>> {
    let aad = [&m3[..HEADER_LEN], th].concat();
    key.open(&aad, &m3[HEADER_LEN..]).ok().map(|p| p.to_vec())
}

/// `id || signature by signer over H(m1 || m2)` under `ctx`.
pub fn auth_plaintext(
    id: [u8; KEY_ID_LEN],
    signer: &SigningKey,
    m1: &[u8],
    m2: &[u8],
    ctx: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Vec<u8> {
    let h = client_auth_hash(m1, m2).unwrap();
    let s = sig::sign(signer, &h, ctx, rng).unwrap();
    [&id[..], s.as_bytes()].concat()
}

/// Raw key id: the SHA-384 fingerprint of the verifying-key file.
pub fn key_id(vk: &VerifyingKey) -> [u8; KEY_ID_LEN] {
    let h = fingerprint(vk);
    let v: Vec<u8> = (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect();
    v.try_into().unwrap()
}
