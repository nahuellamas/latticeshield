//! v2 key exchange building blocks (L21) through the public API:
//! known-answer tests from published vectors, per-suite round trips and the
//! rejection of invalid peer inputs.

use latticeshield_crypto::kex::{server_key_share, ClientKeyShare, KexError};
use latticeshield_crypto::suite::SuiteId;
use rand_core::{CryptoRng, OsRng, RngCore};

/// Test-only RNG that returns a fixed byte script and panics when exhausted.
///
/// Never use outside tests: its output is public.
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
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("invalid hex"))
        .collect()
}

const FIXED_D: [u8; 32] = [0x22; 32];
const FIXED_Z: [u8; 32] = [0x33; 32];
const FIXED_M: [u8; 32] = [0x66; 32];

// ── Round trips ──────────────────────────────────────────────────────────────

#[test]
fn both_sides_derive_the_same_ecdh_and_kem_secrets_for_every_suite() {
    for suite in SuiteId::ALL {
        let client = ClientKeyShare::generate(suite, &mut OsRng);
        let (server, server_side) = server_key_share(
            suite,
            client.ecdh_public_key(),
            client.encapsulation_key(),
            &mut OsRng,
        )
        .expect("honest key share");
        let client_side = client
            .complete(server.ecdh_public_key(), server.ciphertext())
            .expect("honest completion");
        assert_eq!(client_side.ecdh(), server_side.ecdh(), "{suite:?} ECDH");
        assert_eq!(client_side.kem(), server_side.kem(), "{suite:?} KEM");
        assert_ne!(client_side.ecdh(), client_side.kem(), "{suite:?} distinct");
    }
}

#[test]
fn tampered_ciphertext_yields_a_different_kem_secret_for_every_suite() {
    for suite in SuiteId::ALL {
        let client = ClientKeyShare::generate(suite, &mut OsRng);
        let (server, server_side) = server_key_share(
            suite,
            client.ecdh_public_key(),
            client.encapsulation_key(),
            &mut OsRng,
        )
        .unwrap();
        let mut ct = server.ciphertext().to_vec();
        ct[0] ^= 0x01;
        // Implicit rejection (FIPS 203): a key, not an error, but not the honest one.
        let client_side = client.complete(server.ecdh_public_key(), &ct).unwrap();
        assert_eq!(client_side.ecdh(), server_side.ecdh());
        assert_ne!(client_side.kem(), server_side.kem());
    }
}

#[test]
fn inputs_of_the_other_suite_are_rejected() {
    let s1 = ClientKeyShare::generate(SuiteId::X25519MlKem768, &mut OsRng);
    let s2 = ClientKeyShare::generate(SuiteId::P384MlKem1024, &mut OsRng);

    // Suite 2 ECDH key with suite 1 KEM key and vice versa.
    let r = server_key_share(
        SuiteId::P384MlKem1024,
        s1.ecdh_public_key(),
        s2.encapsulation_key(),
        &mut OsRng,
    );
    assert_eq!(r.err(), Some(KexError::InvalidEcdhPublicKey));
    let r = server_key_share(
        SuiteId::P384MlKem1024,
        s2.ecdh_public_key(),
        s1.encapsulation_key(),
        &mut OsRng,
    );
    assert_eq!(r.err(), Some(KexError::InvalidEncapsulationKey));

    let (server2, _) = server_key_share(
        SuiteId::P384MlKem1024,
        s2.ecdh_public_key(),
        s2.encapsulation_key(),
        &mut OsRng,
    )
    .unwrap();
    let (server1, _) = server_key_share(
        SuiteId::X25519MlKem768,
        s1.ecdh_public_key(),
        s1.encapsulation_key(),
        &mut OsRng,
    )
    .unwrap();
    let r = s1.complete(server1.ecdh_public_key(), server2.ciphertext());
    assert_eq!(r.err(), Some(KexError::InvalidCiphertext));
    let r = s2.complete(server1.ecdh_public_key(), server2.ciphertext());
    assert_eq!(r.err(), Some(KexError::InvalidEcdhPublicKey));
}

#[test]
fn error_messages_carry_no_input_bytes() {
    assert_eq!(
        KexError::InvalidEcdhPublicKey.to_string(),
        "ECDH public key rejected"
    );
    assert_eq!(
        KexError::NonContributoryEcdh.to_string(),
        "ECDH shared secret rejected: non-contributory peer key"
    );
    assert_eq!(
        KexError::InvalidEncapsulationKey.to_string(),
        "ML-KEM encapsulation key rejected (FIPS 203 check)"
    );
    assert_eq!(
        KexError::InvalidCiphertext.to_string(),
        "ML-KEM ciphertext rejected: wrong length"
    );
}

// ── X25519 (RFC 7748 section 6.1) ────────────────────────────────────────────

const RFC7748_A: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const RFC7748_A_PUB: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
const RFC7748_B: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
const RFC7748_B_PUB: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
const RFC7748_K: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

#[test]
fn x25519_rfc7748_vector() {
    let a = hex(RFC7748_A);
    let mut rng = ScriptedRng::new(&[&a, &FIXED_D, &FIXED_Z]);
    let client = ClientKeyShare::generate(SuiteId::X25519MlKem768, &mut rng);
    assert_eq!(rng.remaining(), 0, "client draws ECDH secret, d, z");
    assert_eq!(client.ecdh_public_key(), hex(RFC7748_A_PUB));

    let b = hex(RFC7748_B);
    let mut rng = ScriptedRng::new(&[&b, &FIXED_M]);
    let (server, server_side) = server_key_share(
        SuiteId::X25519MlKem768,
        client.ecdh_public_key(),
        client.encapsulation_key(),
        &mut rng,
    )
    .unwrap();
    assert_eq!(rng.remaining(), 0, "server draws ECDH secret, m");
    assert_eq!(server.ecdh_public_key(), hex(RFC7748_B_PUB));
    assert_eq!(server_side.ecdh(), hex(RFC7748_K));

    let client_side = client
        .complete(server.ecdh_public_key(), server.ciphertext())
        .unwrap();
    assert_eq!(client_side.ecdh(), hex(RFC7748_K));
}

/// The seven small-order Curve25519 u-coordinates of the libsodium /
/// Wycheproof x25519 blocklist (0, 1, the order-8 points, p - 1, p, p + 1):
/// every scalar yields an all-zero shared secret, so the exchange must be
/// rejected on both sides. Each is also tried with the ignored high bit set.
const X25519_LOW_ORDER: [&str; 7] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

#[test]
fn x25519_low_order_peer_key_is_rejected_as_non_contributory() {
    for (point, high_bit) in X25519_LOW_ORDER.iter().flat_map(|p| [(p, 0u8), (p, 0x80)]) {
        let mut point = hex(point);
        point[31] |= high_bit;
        let client = ClientKeyShare::generate(SuiteId::X25519MlKem768, &mut OsRng);
        let r = server_key_share(
            SuiteId::X25519MlKem768,
            &point,
            client.encapsulation_key(),
            &mut OsRng,
        );
        assert_eq!(r.err(), Some(KexError::NonContributoryEcdh));

        let (server, _) = server_key_share(
            SuiteId::X25519MlKem768,
            client.ecdh_public_key(),
            client.encapsulation_key(),
            &mut OsRng,
        )
        .unwrap();
        let r = client.complete(&point, server.ciphertext());
        assert_eq!(r.err(), Some(KexError::NonContributoryEcdh));
    }
}

#[test]
fn x25519_wrong_length_public_key_is_rejected() {
    let client = ClientKeyShare::generate(SuiteId::X25519MlKem768, &mut OsRng);
    for len in [0usize, 31, 33] {
        let r = server_key_share(
            SuiteId::X25519MlKem768,
            &vec![9u8; len],
            client.encapsulation_key(),
            &mut OsRng,
        );
        assert_eq!(r.err(), Some(KexError::InvalidEcdhPublicKey), "len {len}");
    }
}

// ── P-384 ECDH (RFC 5903 section 8.2) ────────────────────────────────────────

const RFC5903_I: &str = "099F3C7034D4A2C699884D73A375A67F7624EF7C6B3C0F160647B67414DCE655
                         E35B538041E649EE3FAEF896783AB194";
const RFC5903_GIX: &str = "667842D7D180AC2CDE6F74F37551F55755C7645C20EF73E31634FE72B4C55EE6
                           DE3AC808ACB4BDB4C88732AEE95F41AA";
const RFC5903_GIY: &str = "9482ED1FC0EEB9CAFC4984625CCFC23F65032149E0E144ADA024181535A0F38E
                           EB9FCFF3C2C947DAE69B4C634573A81C";
const RFC5903_R: &str = "41CB0779B4BDB85D47846725FBEC3C9430FAB46CC8DC5060855CC9BDA0AA2942
                         E0308312916B8ED2960E4BD55A7448FC";
const RFC5903_GRX: &str = "E558DBEF53EECDE3D3FCCFC1AEA08A89A987475D12FD950D83CFA41732BC509D
                           0D1AC43A0336DEF96FDA41D0774A3571";
const RFC5903_GRY: &str = "DCFBEC7AACF3196472169E838430367F66EEBE3C6E70C416DD5F0C68759DD1FF
                           F83FA40142209DFF5EAAD96DB9E6386C";
const RFC5903_GIRX: &str = "11187331C279962D93D604243FD592CB9D0A926F422E47187521287E7156C5C4
                            D603135569B9E9D09CF5D4A270F59746";

fn sec1_uncompressed(x: &str, y: &str) -> Vec<u8> {
    let mut out = vec![0x04];
    out.extend(hex(x));
    out.extend(hex(y));
    out
}

#[test]
fn p384_rfc5903_vector() {
    let i = hex(RFC5903_I);
    let mut rng = ScriptedRng::new(&[&i, &FIXED_D, &FIXED_Z]);
    let client = ClientKeyShare::generate(SuiteId::P384MlKem1024, &mut rng);
    assert_eq!(rng.remaining(), 0, "client draws ECDH secret, d, z");
    assert_eq!(
        client.ecdh_public_key(),
        sec1_uncompressed(RFC5903_GIX, RFC5903_GIY)
    );

    let r = hex(RFC5903_R);
    let mut rng = ScriptedRng::new(&[&r, &FIXED_M]);
    let (server, server_side) = server_key_share(
        SuiteId::P384MlKem1024,
        client.ecdh_public_key(),
        client.encapsulation_key(),
        &mut rng,
    )
    .unwrap();
    assert_eq!(rng.remaining(), 0, "server draws ECDH secret, m");
    assert_eq!(
        server.ecdh_public_key(),
        sec1_uncompressed(RFC5903_GRX, RFC5903_GRY)
    );
    assert_eq!(server_side.ecdh(), hex(RFC5903_GIRX), "x-coordinate only");

    let client_side = client
        .complete(server.ecdh_public_key(), server.ciphertext())
        .unwrap();
    assert_eq!(client_side.ecdh(), hex(RFC5903_GIRX));
}

/// Invalid P-384 public keys in the style of Wycheproof `ecdh_secp384r1_test`:
/// each one must be rejected by both the server and the client parse path.
fn invalid_p384_keys() -> Vec<(&'static str, Vec<u8>)> {
    let valid = sec1_uncompressed(RFC5903_GIX, RFC5903_GIY);
    let mut off_curve = valid.clone();
    off_curve[96] ^= 0x01;
    let mut hybrid = valid.clone();
    hybrid[0] = 0x06;
    let mut compressed = vec![0x02 | (valid[96] & 1)];
    compressed.extend_from_slice(&valid[1..49]);
    // x = p (field modulus), not a canonical field element.
    let p = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE
             FFFFFFFF0000000000000000FFFFFFFF";
    let x_is_p = sec1_uncompressed(p, RFC5903_GIY);
    let y_is_p = sec1_uncompressed(RFC5903_GIX, p);
    let mut tag_07 = valid.clone();
    tag_07[0] = 0x07;
    vec![
        ("off-curve point", off_curve),
        ("identity (SEC1 0x00)", vec![0x00]),
        ("all-zero uncompressed", {
            let mut z = vec![0u8; 97];
            z[0] = 0x04;
            z
        }),
        ("wrong length 96", valid[..96].to_vec()),
        ("wrong length 98", [valid.as_slice(), &[0]].concat()),
        ("compressed encoding", compressed),
        ("hybrid encoding", hybrid),
        ("x equal to p", x_is_p),
        ("y equal to p", y_is_p),
        ("hybrid encoding tag 0x07", tag_07),
        ("empty", Vec::new()),
    ]
}

#[test]
fn p384_invalid_public_keys_are_rejected_on_both_sides() {
    let client = ClientKeyShare::generate(SuiteId::P384MlKem1024, &mut OsRng);
    let (server, _) = server_key_share(
        SuiteId::P384MlKem1024,
        client.ecdh_public_key(),
        client.encapsulation_key(),
        &mut OsRng,
    )
    .unwrap();
    for (name, key) in invalid_p384_keys() {
        let r = server_key_share(
            SuiteId::P384MlKem1024,
            &key,
            client.encapsulation_key(),
            &mut OsRng,
        );
        assert_eq!(
            r.err(),
            Some(KexError::InvalidEcdhPublicKey),
            "server: {name}"
        );
    }
    for (name, key) in invalid_p384_keys() {
        let client = ClientKeyShare::generate(SuiteId::P384MlKem1024, &mut OsRng);
        let r = client.complete(&key, server.ciphertext());
        assert_eq!(
            r.err(),
            Some(KexError::InvalidEcdhPublicKey),
            "client: {name}"
        );
    }
}

// ── ML-KEM-1024 (FIPS 203, NIST ACVP) ────────────────────────────────────────
//
// Source: NIST ACVP-Server, commit 65370b861b96efd30dfe0daae607bde26a78a5c8
// keyGen:     https://github.com/usnistgov/ACVP-Server/blob/65370b861b96efd30dfe0daae607bde26a78a5c8/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
//             (tgId 3, ML-KEM-1024, tcId 51)
// encapDecap: https://github.com/usnistgov/ACVP-Server/blob/65370b861b96efd30dfe0daae607bde26a78a5c8/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
//             (tgId 3, ML-KEM-1024 encapsulation, tcId 51)

#[test]
fn acvp_mlkem1024_keygen_vector() {
    let i = hex(RFC5903_I);
    let (d, z) = (hex(ACVP_KEYGEN_D), hex(ACVP_KEYGEN_Z));
    let mut rng = ScriptedRng::new(&[&i, &d, &z]);
    let client = ClientKeyShare::generate(SuiteId::P384MlKem1024, &mut rng);
    assert_eq!(rng.remaining(), 0);
    assert_eq!(client.encapsulation_key(), hex(ACVP_KEYGEN_EK));

    // The generated decapsulation key recovers what is encapsulated to it.
    let (server, server_side) = server_key_share(
        SuiteId::P384MlKem1024,
        client.ecdh_public_key(),
        client.encapsulation_key(),
        &mut OsRng,
    )
    .unwrap();
    let client_side = client
        .complete(server.ecdh_public_key(), server.ciphertext())
        .unwrap();
    assert_eq!(client_side.kem(), server_side.kem());
}

#[test]
fn acvp_mlkem1024_encapsulation_vector() {
    let client = ClientKeyShare::generate(SuiteId::P384MlKem1024, &mut OsRng);
    let r = hex(RFC5903_R);
    let m = hex(ACVP_ENCAP_M);
    let mut rng = ScriptedRng::new(&[&r, &m]);
    let (server, server_side) = server_key_share(
        SuiteId::P384MlKem1024,
        client.ecdh_public_key(),
        &hex(ACVP_ENCAP_EK),
        &mut rng,
    )
    .expect("ACVP key must be accepted");
    assert_eq!(rng.remaining(), 0);
    assert_eq!(server.ciphertext(), hex(ACVP_ENCAP_C));
    assert_eq!(server_side.kem(), hex(ACVP_ENCAP_K));
}

// ── Invalid encapsulation keys and ciphertexts ───────────────────────────────

const Q: u16 = 3329;

/// Valid ML-KEM key of `suite` with coefficient 0 (byte 0 and low nibble of
/// byte 1) or the last coefficient (high nibble of byte len-34 and byte
/// len-33; the final 32 bytes are the seed rho) set to `v`. For ML-KEM-768
/// these are bytes 1150/1151, for ML-KEM-1024 bytes 1534/1535.
fn ek_with_coefficient(suite: SuiteId, first: bool, v: u16) -> Vec<u8> {
    let client = ClientKeyShare::generate(suite, &mut OsRng);
    let mut ek = client.encapsulation_key().to_vec();
    let last = ek.len() - 32 - 2;
    if first {
        ek[0] = (v & 0xFF) as u8;
        ek[1] = (ek[1] & 0xF0) | (v >> 8) as u8;
    } else {
        ek[last] = (ek[last] & 0x0F) | (((v & 0xF) as u8) << 4);
        ek[last + 1] = (v >> 4) as u8;
    }
    ek
}

#[test]
fn mlkem_coefficient_boundary_at_first_and_last_position_for_every_suite() {
    for suite in SuiteId::ALL {
        let peer = ClientKeyShare::generate(suite, &mut OsRng);
        for first in [true, false] {
            for (v, ok) in [(Q, false), (0xFFF, false), (Q - 1, true)] {
                let ek = ek_with_coefficient(suite, first, v);
                let r = server_key_share(suite, peer.ecdh_public_key(), &ek, &mut OsRng);
                if ok {
                    assert!(r.is_ok(), "{suite:?} first={first} v={v} must be accepted");
                } else {
                    assert_eq!(
                        r.err(),
                        Some(KexError::InvalidEncapsulationKey),
                        "{suite:?} first={first} v={v}"
                    );
                }
            }
        }
    }
}

#[test]
fn wrong_length_encapsulation_keys_and_ciphertexts_are_rejected() {
    for suite in SuiteId::ALL {
        let p = suite.params();
        let client = ClientKeyShare::generate(suite, &mut OsRng);
        let ek = client.encapsulation_key();
        for bad in [&ek[..ek.len() - 1], &[ek, &[0u8]].concat()[..], &[][..]] {
            let r = server_key_share(suite, client.ecdh_public_key(), bad, &mut OsRng);
            assert_eq!(
                r.err(),
                Some(KexError::InvalidEncapsulationKey),
                "{suite:?}"
            );
        }
        let (server, _) =
            server_key_share(suite, client.ecdh_public_key(), ek, &mut OsRng).unwrap();
        for len in [p.kem_ciphertext_len - 1, p.kem_ciphertext_len + 1] {
            let client = ClientKeyShare::generate(suite, &mut OsRng);
            let r = client.complete(server.ecdh_public_key(), &vec![0u8; len]);
            assert_eq!(
                r.err(),
                Some(KexError::InvalidCiphertext),
                "{suite:?} {len}"
            );
        }
    }
}

const ACVP_KEYGEN_D: &str = "49ac8b99bb1e6a8ea818261f8be68bdeaa52897e7ec6c40b530bc760ab77dce3";
const ACVP_KEYGEN_Z: &str = "99e3246884181f8e1dd44e0c7629093330221fd67d9b7d6e1510b2dbad8762f7";
const ACVP_KEYGEN_EK: &str = concat!(
    "a04184d4bc7b532a0f70a54d7757cde6175a6843b861cb2bc4830c0012554cfc5d2c8a2027aa3cd967130e9b96241b11",
    "c4320c7649cc23a71bafe691afc08e680bcef42907000718e4eace8da28214197be1c269da9cb541e1a3ce97cfadf9c6",
    "058780fe6793dbfa8218a2760b802b8da2aa271a38772523a76736a7a31b9d3037ad21cebb11a472b8792eb17558b940",
    "e70883f264592c689b240bb43d5408bf446432f412f4b9a5f6865cc252a43cf40a320391555591d67561fdd05353ab6b",
    "019b3a08a73353d51b6113ab2fa51d975648ee254af89a230504a236a4658257740bdcbbe1708ab022c3c588a410db3b",
    "9c308a06275bdf5b4859d3a2617a295e1a22f90198bad0166f4a943417c5b831736cb2c8580abfde5714b586abeec0a1",
    "75a08bc710c7a2895de93ac438061bf7765d0d21cd418167caf89d1efc3448bcbb96d69b3e010c82d15cab6cacc6799d",
    "3639669a5b21a633c865f8593b5b7bc800262bb837a924a6c5440e4fc73b41b23092c3912f4c6bebb4c7b4c62908b037",
    "75666c22220df9c88823e344c7308332345c8b795d34e8c051f21f5a21c214b69841358709b1c305b32cc2c3806ae9cc",
    "d3819fff4507fe520fbfc27199bc23be6b9b2d2ac1717579ac769279e2a7aac68a371a47ba3a7dbe016f14e1a7273336",
    "63c4a5cd1a0f8836cf7b5c49ac51485ca60345c990e06888720003731322c5b8cd5e6907fda1157f468fd3fc20fa8175",
    "eec95c291a262ba8c5be990872418930852339d88a19b37fefa3cfe82175c224407ca414baeb37923b4d2d83134ae154",
    "e490a9b45a0563b06c953c3301450a2176a07c614a74e3478e48509f9a60ae945a8ebc7815121d90a3b0e07091a096cf",
    "02c57b25bca58126ad0c629ce166a7edb4b33221a0d3f72b85d562ec698b7d0a913d73806f1c5c87b38ec003cb303a3d",
    "c51b4b35356a67826d6edaa8feb93b98493b2d1c11b676a6ad9506a1aaae13a824c7c08d1c6c2c4dba9642c76ea7f6c8",
    "264b64a23ccca9a74635fcbf03e00f1b5722b214376790793b2c4f0a13b5c40760b4218e1d2594dcb30a70d9c1782a5d",
    "d30576fa4144bfc8416eda8118fc6472f56a979586f33bb070fb0f1b0b10bc4897ebe01bca3893d4e16adb25093a7417",
    "d0708c83a26322e22e6330091e30152bf823597c04ccf4cfc7331578f43a2726ccb428289a90c863259dd180c5ff142b",
    "ef41c7717094be07856da2b140fa67710967356aa47dfbc8d255b4722ab86d439b7e0a6090251d2d4c1ed5f20bbe6807",
    "bf65a90b7cb2ec0102af02809dc9ac7d0a3abc69c18365bcff59185f33996887746185906c0191aed4407e139446459b",
    "e29c6822717644353d24ab6339156a9c424909f0a9025bb74720779be43f16d81c8cc666e99710d8c68bb5cc4e12f314",
    "e925a551f09cc59003a1f88103c254bb978d75f394d3540e31e771cda36e39ec54a62b5832664d821a72f1e6afbba27f",
    "84295b2694c498498e812bc8e9378fe541cec5891b25062901cb7212e3cdc46179ec5bcec10bc0b9311de05074290687",
    "fd6a5392671654284cd9c8cc3eba80eb3b662eb53eb75116704a1feb5c2d056338532868ddf24eb8992ab8565d9e490c",
    "adf14804360daa90718eab616bab0765d33987b47efb6599c5563235e61e4be670e97955ab292d9732cb8930948ac82d",
    "f230ac72297a23679d6b94c17f1359483254fedc2f05819f0d069a443b78e3fc6c3ef4714b05a3fca81cbba60242a706",
    "0cd885d8f39981bb18092b23daa59fd9578388688a09bba079bc809a54843a60385e2310bbcbcc0213ce3dfaab33b47f",
    "9d6305bc95c6107813c585c4b657bf30542833b14949f573c0612ad524baae69590c1277b86c286571bf66b3cff46a38",
    "58c09906a794df4a06e9d4b0a2e43f10f72a6c6c47e5646e2c799b71c33ed2f01eeb45938eb7a4e2e2908c53558a540d",
    "350369fa189c616943f7981d7618cf02a5b0a2bcc422e857d1a47871253d08293c1c179bcdc0437069107418205fdb98",
    "56623b8ca6b694c96c084b17f13bb6df12b2cfbbc2b0e0c34b00d0fcd0aecfb27924f6984e747be2a09d83a8664590a8",
    "077331491a4f7d720843f23e652c6fa840308db4020337aad37967034a9fb523b67ca70330f02d9ea20c1e84cb8e5757",
    "c9e1896b60581441ed618aa5b26da56c0a5a73c4dcfd755e610b4fc81ff84e21",
);
const ACVP_ENCAP_EK: &str = concat!(
    "307a4cea4148219b958ea0b7886659235a4d1980b192610847d86ef32739f94c3b446c4d81d89b8b422a9d079c88b11a",
    "caf321b014294e18b296e52f3f744cf9634a4fb01db0d99ef20a633a552e76a0585c6109f018768b763af3678b478008",
    "9c1342b96907a29a1c11521c744c2797d0bf2b9ccdca614672b45076773f458a31ef869be1eb2efeb50d0e37495dc5ca",
    "55e07528934f6293c4168027d0e53d07facc6630cb08197e53fb193a171135dc8ad9979402a71b6926bcdcdc47b93401",
    "910a5fcc1a813b682b09ba7a72d2486d6c799516465c14729b26949b0b7cbc7c640f267fed80b162c51fd8e09227c101",
    "d505a8fae8a2d7054e28a78ba8750decf9057c83979f7abb084945648006c5b28804f34e73b238111a65a1f500b1cc60",
    "6a848f2859070beba7573179f36149cf5801bf89a1c38cc278415528d03bdb943f96280c8cc52042d9b91faa9d6ea7bc",
    "bb7ab1897a3266966f78393426c76d8a49578b98b159ebb46ee0a883a270d8057cd0231c86906a91dbbade6b2469581e",
    "2bca2fea8389f7c74bcd70961ea5b934fbcf9a6590bf86b8db548854d9a3fb30110433bd7a1b659ca8568085639237b3",
    "bdc37b7fa716d482a25b54106b3a8f54d3aa99b5123da96066904592f3a54ee23a7981ab608a2f4413cc658946c6d778",
    "0ea765644b3cc06c70034ab4eb351912e7715b56755d09021571bf340ab92598a24e811893195b96a1629f8041f58658",
    "431561fc0ab15292b913ec473f04479bc145cd4c563a286235646cd305a9be1014e2c7b130c33eb77cc4a0d9786bd6bc",
    "2a954bf3005778f8917ce13789bbb962807858b67731572b6d3c9b4b5206fac9a7c8961698d88324a915186899b29923",
    "f08442a3d386bd416bcc9a100164c930ec35eafb6ab35851b6c8ce6377366a175f3d75298c518d44898933f53dee6171",
    "45093379c4659f68583b2b28122666bec57838991ff16c368dd22c36e780c91a3582e25e19794c6bf2ab42458a8dd770",
    "5de2c2aa20c054e84b3ef35032798626c248263253a71a11943571340a978cd0a602e47dee540a8814ba06f31414797c",
    "df6049582361bbaba387a83d89913fe4c0c112b95621a4bda8123a14d1a842fb57b83a4fbaf33a8e552238a596aae7a1",
    "50d75da648bc44644977ba1f87a4c68a8c4bd245b7d00721f7d64e822b085b901312ec37a8169802160cce1160f010be",
    "8cbcace8e7b005d7839234a707868309d03784b4273b1c8a160133ed298184704625f29cfa086d13263ee5899123c596",
    "ba788e5c54a8e9ba829b8a9d904bc4bc0bbea76bc53ff811214598472c9c202b73eff035dc09703af7bf1babaac73193",
    "cb46117a7c9492a43fc95789a924c5912787b2e2090ebbcfd3796221f06debf9cf70e056b8b9161d6347f47335f3e177",
    "6da4bb87c15cc826146ff0249a413b45aa93a805196ea453114b524e310aedaa46e3b99642368782566d049a726d6cca",
    "910993aed621d0149ea588a9abd909dbb69aa22829d9b83ada2209a6c2659f2169d668b9314842c6e22a74958b4c25bb",
    "dcd293d99cb609d866749a485dfb56024883cf5465dba0363206587f45597f89002fb8607232138e03b2a894525f2653",
    "70054b48863614472b95d0a2303442e378b0dd1c75acbab971a9a8d1281c79613acec6933c377b3c578c2a61a1ec181b",
    "101297a37cc5197b2942f6a0e4704c0ec63540481b9f159dc255b59bb55df496ae54217b7689bd51dba0383a3d72d852",
    "ffca76df05b66eeccbd47bc53040817628c71e361d6af889084916b408a466c96e7086c4a60a10fcf7537bb94afbcc7d",
    "437590919c28650c4f2368259226a9bfda3a3a0ba1b5087d9d76442fd786c6f81c68c0360d7194d7072c4533aea86c2d",
    "1f8c0a27696066f6cfd11003f797270b32389713cffa093d991b63844c385e72277f166f5a3934d6bb89a4788de28321",
    "defc7457ab484bd30986dc1dab3008cd7b22f69702fabb9a1045407da4791c3590ff599d81d688cfa7cc12a68c50f51a",
    "1009411b44850f9015dc84a93b17c7a207552c661ea9838e31b95ead546248e56be7a5130505268771199880a141771a",
    "9e47acfed590cb3aa7cb7c5f74911d8912c29d6233f4d53bc64139e2f55be75507dd77868e384aec581f3f411db1a742",
    "972d3ebfd3315c84a5ad63a0e75c8bca3e3041e05d9067aff3b1244f763e7983",
);
const ACVP_ENCAP_M: &str = "59c5154c04ae43aaff32700f081700389d54bec4c37c088b1c53f66212b12c72";
const ACVP_ENCAP_C: &str = concat!(
    "e2d5fd4c13cea0b52d874fea9012f3a51743a1093710bbf23950f9147a472ee5533928a2f46d592f35da8b4f758c893b",
    "0d7b98948be447b17cb2ae58af8a489ddd9232b99b1c0d2de77caa472bc3bbd4a7c60dbfdca92ebf3a1ce1c22dad13e8",
    "87004e2924fd22656f5e508791de06d85e1a1426808ed9a89f6e2fd3c245d4758b22b02cade33b60fc889a33fc4447ed",
    "ebbfd4530de86596a33789d5dba6e6ec9f89879af4be4909a69017c9bb7a5e31815ea5f132eec4984faa7ccf594dd00d",
    "4d8487e45621af8f6e330551439c93ec078a7a3cc1594af91f8417375fd6088ceb5e85c67099091bac11498a0d711455",
    "f5e0d95cd7bbe5cdd8fecb319e6853c23c9be2c763df578666c40a40a87486e46ba8716146192904510a6dc59da80258",
    "25283d684db91410b4f12c6d8fbd0add75d3098918cb04ac7bc4db0d6bcdf1194dd86292e05b7b8630625b589cc509d2",
    "15bbd06a2e7c66f424cdf8c40ac6c1e5ae6c964b7d9e92f95fc5c8852281628b81b9afabc7f03be3f62e8047bb88d01c",
    "68687b8dd4fe63820062b6788a53729053826ed3b7c7ef8241e19c85117b3c5341881d4f299e50374c8eefd5560bd183",
    "19a7963a3d02f0fbe84bc484b5a4018b97d274191c95f702bab9b0d105faf9fdcff97e437236567599faf73b075d4061",
    "04d403cdf81224da590bec2897e30109e1f2e5ae4610c809a73f638c84210b3447a7c8b6dddb5ae200bf20e2fe4d4ba6",
    "c6b12767fb8760f66c5118e7a9935b41c9a471a1d3237688c1e618cc3be936aa3f5e44e086820b810e063211fc21c404",
    "4b3ac4d00df1bcc7b24dc07ba48b23b0fc12a3ed3d0a5cf7671415ab9cf21286fe63fb41418570555d4739b88104a859",
    "3f293025a4e3ee7c67e4b48e40f6ba8c09860c3fbbe55d45b45fc9ab629b17c276c9c9e2af3a043beafc18fd4f25ee7f",
    "83bddcd2d93914b7ed4f7c9af127f3f15c277be16551fef3ae03d7b9143f0c9c019ab97eea076366131f518363711b34",
    "e96d3f8a513f3e20b1d452c4b7ae3b975ea94d880dac6693399750d02220403f0d3e3fc1172a4de9dc280eaf0fee2883",
    "a6660bf5a3d246ff41d21b36ea521cf7aa689f800d0f86f4fa1057d8a13f9da8fffd0dc1fad3c04bb1cccb7c834db051",
    "a7ac2e4c60301996c93071ea416b421759935659cf62ca5f13ae07c3b195c148159d8beb03d440b00f5305765f20c0c4",
    "6eee59c6d16206402db1c715e888bde59c781f35a7cc7c1c5ecb2155ae3e959c0964cc1ef8d7c69d1458a9a42f95f4c6",
    "b5b996345712aa290fbbf7dfd4a6e86463022a3f4725f6511bf7ea5e95c707cd3573609aadeaf540152c495f37fe6ec8",
    "bb9fa2aa61d15735934f4737928fde90ba995722465d4a64505a5201f07aa58cfd8ae226e02070b2dbf512b975319a7e",
    "8753b4fdae0eb4922869cc8e25c4a5560c2a0685de3ac392a8925ba882004894742e43ccfc277439ec8050a9aeb42932",
    "e01c840dfcedcc34d3991289a62c17d1284c839514b93351dbb2dda81f924565d70e7079d5b8126caab7a4a1c731655a",
    "53bcc09f5d63ec9086dea650055985edfa8297d9c95410c5d1894d17d5930549adbc2b8733c99fe62e17c4de34a5d89b",
    "12d18e42a422d2ce779c2c28eb2d98003d5cd323fcbecf02b5066e0e734810f09ed89013c00f011bd220f2e5d6a362df",
    "90599198a093b03c8d8efbfe0b617592faf1e64220c4440b53ffb47164f369c95290ba9f3108d686c57db645c53c012e",
    "57af25bd6693e2cc6b57651af1591fe5d8916640ec017c253df0606bb6b3035fae748f3d4034223b1b5efbf5283e778c",
    "1094291cf7b19be0f317350e6f8518fde0efb1381fb6e16c241f7f17a5210693a274159e7fac868cd0dc4359c3d9eefe",
    "a0d9e31e43fa651392c65a543a59b3eee3a639dc9417d056a5ff0f160beee2eac29a7d88c0982cf70b5a46379f21e506",
    "aac61a9bb1b8c2b9dab0e44a823b61d0aa11d94f76a4a8e21f9d4280683208f4ea911116f6fd6a97426934ec3426b8c8",
    "f703da85e9dcf99336136003728b8ecdd04a389f6a817a78bfa61ba46020bf3c34829508f9d06d1553cd987aac380d86",
    "f168843ba3904de5f7058a41b4cd388bc9ce3aba7ee7139b7fc9e5b8cfaaa38990bd4a5db32e2613e7ec4f5f8b1292a3",
    "8c6f4ff5a40490d76b126652fcf86e245235d636c65cd102b01e22781a72918c",
);
const ACVP_ENCAP_K: &str = "7264bde5c6cec14849693e2c3c86e48f80958a4f6186fc69333a4148e6e497f3";
