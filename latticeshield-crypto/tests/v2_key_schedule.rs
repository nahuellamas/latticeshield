//! Protocol v2 combiner and key schedule (L21) through the public `schedule` API.
//!
//! `tests/vectors/v2_key_schedule.json` is meant to be shared with the JS SDK. Its
//! expected values were computed with Python 3 `hashlib`/`hmac` (HKDF written out
//! from RFC 5869), independently of this crate; see its "method" field.

use latticeshield_crypto::kex::{server_key_share, ClientKeyShare};
use latticeshield_crypto::schedule::{
    combine, CombinerInput, Field, KeySchedule, ScheduleError, CLIENT_AUTH_TAG_LEN, NONCE_LEN,
    TRAFFIC_KEY_LEN,
};
use latticeshield_crypto::suite::SuiteId;
use rand_core::OsRng;
use sha2::{Digest, Sha256};

const VECTORS: &str = include_str!("vectors/v2_key_schedule.json");

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// One suite object of the vectors file (no serde in this crate).
struct Vector(&'static str);

impl Vector {
    fn all() -> Vec<Vector> {
        VECTORS
            .split("\"suite_id\": \"")
            .skip(1)
            .map(Vector)
            .collect()
    }

    fn suite(&self) -> SuiteId {
        SuiteId::from_wire_id(u16::from_str_radix(&self.0[..4], 16).unwrap()).unwrap()
    }

    fn get(&self, name: &str) -> Vec<u8> {
        let needle = format!("\"{name}\": \"");
        let start = self
            .0
            .find(&needle)
            .unwrap_or_else(|| panic!("missing {name}"))
            + needle.len();
        let end = start + self.0[start..].find('"').unwrap();
        hex(&self.0[start..end])
    }
}

/// Owned inputs, so single fields can be changed.
#[derive(Clone)]
struct Inputs {
    suite: SuiteId,
    f: [Vec<u8>; 6],
    client_nonce: [u8; 32],
    server_nonce: [u8; 32],
    th: Vec<u8>,
}

const INPUT_FIELDS: [(&str, Field); 6] = [
    ("ecdh_shared_secret", Field::EcdhSharedSecret),
    ("kem_shared_secret", Field::KemSharedSecret),
    ("kem_ciphertext", Field::KemCiphertext),
    ("client_ecdh_public", Field::ClientEcdhPublicKey),
    ("server_ecdh_public", Field::ServerEcdhPublicKey),
    ("kem_encapsulation_key", Field::KemEncapsulationKey),
];

impl Inputs {
    fn from(v: &Vector) -> Self {
        Self {
            suite: v.suite(),
            f: INPUT_FIELDS.map(|(n, _)| v.get(n)),
            client_nonce: v.get("client_nonce").try_into().unwrap(),
            server_nonce: v.get("server_nonce").try_into().unwrap(),
            th: v.get("transcript_hash"),
        }
    }

    fn combiner(&self) -> CombinerInput<'_> {
        CombinerInput {
            ecdh_shared_secret: &self.f[0],
            kem_shared_secret: &self.f[1],
            kem_ciphertext: &self.f[2],
            client_ecdh_public: &self.f[3],
            server_ecdh_public: &self.f[4],
            kem_encapsulation_key: &self.f[5],
        }
    }

    fn derive(&self) -> Result<KeySchedule, ScheduleError> {
        KeySchedule::derive(
            self.suite,
            &self.combiner(),
            &self.client_nonce,
            &self.server_nonce,
            &self.th,
        )
    }

    /// (c2s, s2c, confirmation key, client-auth key).
    fn keys(&self) -> [Vec<u8>; 4] {
        let mut ks = self.derive().unwrap();
        let ca = ks.take_client_auth_key().unwrap().as_bytes().to_vec();
        [
            ks.client_to_server().as_bytes().to_vec(),
            ks.server_to_client().as_bytes().to_vec(),
            ks.confirmation().as_bytes().to_vec(),
            ca,
        ]
    }
}

fn assert_all_keys_differ(base: &[Vec<u8>; 4], other: &[Vec<u8>; 4], what: &str) {
    for i in 0..4 {
        assert_ne!(base[i], other[i], "{what}: key {i} unchanged");
    }
}

#[test]
fn vectors_match_for_both_suites() {
    let vs = Vector::all();
    assert_eq!(
        vs.iter().map(Vector::suite).collect::<Vec<_>>(),
        SuiteId::ALL.to_vec()
    );
    for v in &vs {
        let inp = Inputs::from(v);
        let ikm = combine(inp.suite, &inp.combiner()).unwrap();
        assert_eq!(Sha256::digest(&*ikm).to_vec(), v.get("ikm_sha256"));
        assert_eq!(*ikm, inp.f.concat(), "ikm is the L21 concatenation");
        let mut ks = inp.derive().unwrap();
        assert_eq!(
            ks.take_client_auth_key().unwrap().as_bytes(),
            &v.get("client_auth_key")[..]
        );
        assert_eq!(
            ks.client_to_server().as_bytes(),
            &v.get("traffic_key_c2s")[..]
        );
        assert_eq!(
            ks.server_to_client().as_bytes(),
            &v.get("traffic_key_s2c")[..]
        );
        assert_eq!(ks.confirmation().as_bytes(), &v.get("confirmation_key")[..]);
        let mac = ks.confirmation().mac(&inp.th).unwrap();
        assert_eq!(mac, v.get("confirmation_mac"));
        assert_eq!(ks.confirmation().verify(&inp.th, &mac), Ok(()));
    }
}

#[test]
fn sizes_follow_the_suite_registry() {
    assert_eq!((NONCE_LEN, TRAFFIC_KEY_LEN), (32, 32));
    for v in Vector::all() {
        let inp = Inputs::from(&v);
        let ks = inp.derive().unwrap();
        let hl = inp.suite.params().hash_output_len;
        assert_eq!(ks.confirmation().as_bytes().len(), hl);
        assert_eq!(ks.confirmation().mac(&inp.th).unwrap().len(), hl);
    }
}

#[test]
fn every_single_input_change_changes_every_key() {
    for v in Vector::all() {
        let base = Inputs::from(&v);
        let keys = base.keys();
        assert_ne!(keys[0], keys[1]);
        assert_ne!(keys[0], keys[2][..32]);
        assert_ne!(keys[1], keys[2][..32]);
        for i in 0..3 {
            assert_ne!(keys[3], keys[i][..32], "client-auth key equals key {i}");
        }

        for (i, (name, _)) in INPUT_FIELDS.iter().enumerate() {
            for pos in [0, base.f[i].len() - 1] {
                let mut m = base.clone();
                m.f[i][pos] ^= 0x01;
                assert_all_keys_differ(&keys, &m.keys(), name);
            }
        }
        let mut m = base.clone();
        m.client_nonce[0] ^= 1;
        assert_all_keys_differ(&keys, &m.keys(), "client nonce");
        let mut m = base.clone();
        m.server_nonce[31] ^= 1;
        assert_all_keys_differ(&keys, &m.keys(), "server nonce");
        let mut m = base.clone();
        m.th[0] ^= 1;
        assert_all_keys_differ(&keys, &m.keys(), "transcript hash");

        let mut m = base.clone();
        std::mem::swap(&mut m.client_nonce, &mut m.server_nonce);
        assert_all_keys_differ(&keys, &m.keys(), "swapped nonces");
        let mut m = base.clone();
        m.f.swap(3, 4);
        assert_all_keys_differ(&keys, &m.keys(), "swapped ECDH public keys");
    }
}

#[test]
fn suite_is_bound_into_the_keys() {
    // Suite 0x0001 inputs, with only the suite id changed: the lengths no longer
    // match, so the suite cannot be swapped silently.
    let v = &Vector::all()[0];
    let mut m = Inputs::from(v);
    m.suite = SuiteId::P384MlKem1024;
    assert!(matches!(m.derive(), Err(ScheduleError::WrongLength { .. })));
    // The suite id is also in every info string; the two vector suites share no key.
    let a = Inputs::from(&Vector::all()[0]).keys();
    let b = Inputs::from(&Vector::all()[1]).keys();
    for i in 0..4 {
        assert_ne!(a[i], b[i]);
    }
}

#[test]
fn wrong_lengths_are_rejected_with_typed_errors() {
    for v in Vector::all() {
        let base = Inputs::from(&v);
        for (i, (_, field)) in INPUT_FIELDS.iter().enumerate() {
            let expected = base.f[i].len();
            for actual in [0, expected - 1, expected + 1, expected * 4] {
                let mut m = base.clone();
                m.f[i].resize(actual, 0xaa);
                let err = Err(ScheduleError::WrongLength {
                    field: *field,
                    expected,
                    actual,
                });
                assert_eq!(combine(m.suite, &m.combiner()).map(|_| ()), err);
                assert_eq!(m.derive().map(|_| ()), err);
            }
        }
        let expected = base.th.len();
        let ks = base.derive().unwrap();
        for actual in [0, expected - 1, expected + 1, 1024] {
            let mut m = base.clone();
            m.th.resize(actual, 0x55);
            let err = Err(ScheduleError::WrongLength {
                field: Field::TranscriptHash,
                expected,
                actual,
            });
            assert_eq!(m.derive().map(|_| ()), err);
            assert_eq!(ks.confirmation().mac(&m.th), err.map(|_: ()| Vec::new()));
            assert_eq!(ks.confirmation().verify(&m.th, &[0u8; 48]), err);
        }
    }
}

#[test]
fn confirmation_mac_verification() {
    for v in Vector::all() {
        let inp = Inputs::from(&v);
        let ks = inp.derive().unwrap();
        let ck = ks.confirmation();
        let mac = ck.mac(&inp.th).unwrap();
        assert_eq!(ck.verify(&inp.th, &mac), Ok(()));
        let fail = Err(ScheduleError::ConfirmationFailed);

        for i in [0, mac.len() / 2, mac.len() - 1] {
            let mut bad = mac.clone();
            bad[i] ^= 0x80;
            assert_eq!(ck.verify(&inp.th, &bad), fail);
        }
        let mut th = inp.th.clone();
        th[5] ^= 0x01;
        assert_eq!(ck.verify(&th, &mac), fail);
        assert_eq!(ck.verify(&inp.th, &mac[..mac.len() - 1]), fail);
        assert_eq!(ck.verify(&inp.th, &mac[..16]), fail);
        assert_eq!(ck.verify(&inp.th, &[]), fail);
        let mut longer = mac.clone();
        longer.push(0);
        assert_eq!(ck.verify(&inp.th, &longer), fail);

        // One-bit change of the key: a schedule whose confirmation key differs.
        let mut m = inp.clone();
        m.f[0][0] ^= 0x01;
        let other = m.derive().unwrap();
        assert_eq!(other.confirmation().verify(&inp.th, &mac), fail);
    }
}

#[test]
fn key_types_redact_debug() {
    let inp = Inputs::from(&Vector::all()[1]);
    let ks = inp.derive().unwrap();
    let dump = format!(
        "{ks:?} {:?} {:?} {:?}",
        ks.client_to_server(),
        ks.server_to_client(),
        ks.confirmation()
    );
    assert!(dump.contains("REDACTED"));
    for k in inp.keys() {
        let h: String = k[..4].iter().map(|b| format!("{b:02x}")).collect();
        assert!(!dump.contains(&h), "{dump}");
        let dec = format!("{:?}", &k[..4]);
        assert!(!dump.contains(&dec[1..dec.len() - 1]), "{dump}");
    }
}

#[test]
fn kex_then_schedule_gives_equal_keys_on_both_sides() {
    for suite in SuiteId::ALL {
        let client = ClientKeyShare::generate(suite, &mut OsRng);
        let c_pk = client.ecdh_public_key().to_vec();
        let ek = client.encapsulation_key().to_vec();
        let (server_share, server_secrets) =
            server_key_share(suite, &c_pk, &ek, &mut OsRng).unwrap();
        let client_secrets = client
            .complete(server_share.ecdh_public_key(), server_share.ciphertext())
            .unwrap();
        let (cn, sn) = ([7u8; 32], [9u8; 32]);
        let th = vec![0x42u8; suite.params().hash_output_len];

        let derive = |ss: &latticeshield_crypto::kex::KexSecrets| {
            let input = CombinerInput {
                ecdh_shared_secret: ss.ecdh(),
                kem_shared_secret: ss.kem(),
                kem_ciphertext: server_share.ciphertext(),
                client_ecdh_public: &c_pk,
                server_ecdh_public: server_share.ecdh_public_key(),
                kem_encapsulation_key: &ek,
            };
            KeySchedule::derive(suite, &input, &cn, &sn, &th).unwrap()
        };
        let (c, s) = (derive(&client_secrets), derive(&server_secrets));
        assert_eq!(
            c.client_to_server().as_bytes(),
            s.client_to_server().as_bytes()
        );
        assert_eq!(
            c.server_to_client().as_bytes(),
            s.server_to_client().as_bytes()
        );
        assert_eq!(c.confirmation().as_bytes(), s.confirmation().as_bytes());
        let mac = s.confirmation().mac(&th).unwrap();
        assert_eq!(c.confirmation().verify(&th, &mac), Ok(()));
    }
}

#[test]
fn client_auth_key_is_handed_out_once_and_seals_with_the_aad() {
    for v in Vector::all() {
        let inp = Inputs::from(&v);
        let mut ks = inp.derive().unwrap();
        let key = ks.take_client_auth_key().unwrap();
        // Handed out once: a second take finds nothing; seal and open consume the key.
        assert!(ks.take_client_auth_key().is_none());
        assert_eq!(format!("{key:?}"), "ClientAuthKey([REDACTED])");
        let aad = b"header and transcript";
        let pt = b"key id and signature";
        let ct = key.seal(aad, pt);
        assert_eq!(ct.len(), pt.len() + CLIENT_AUTH_TAG_LEN);
        assert_ne!(&ct[..pt.len()], pt);
        let open = |aad: &[u8], ct: &[u8]| {
            let mut k = inp.derive().unwrap();
            k.take_client_auth_key()
                .unwrap()
                .open(aad, ct)
                .map(|p| p.to_vec())
        };
        assert_eq!(open(aad, &ct), Ok(pt.to_vec()));
        let fail = Err(ScheduleError::ClientAuthDecryptionFailed);
        assert_eq!(open(b"header and transcripT", &ct), fail);
        for i in [0, pt.len(), ct.len() - 1] {
            let mut bad = ct.clone();
            bad[i] ^= 1;
            assert_eq!(open(aad, &bad), fail, "byte {i}");
        }
        assert_eq!(open(aad, &ct[..ct.len() - 1]), fail);
        assert_eq!(open(aad, &[]), fail);
        // Fixed zero nonce: the same key seals the same input to the same bytes.
        let mut again = inp.derive().unwrap();
        assert_eq!(again.take_client_auth_key().unwrap().seal(aad, pt), ct);
    }
}

#[test]
fn confirmation_mac_rejects_every_bit_flip_truncation_and_extension() {
    // Regression pins from the T4.1c verification (existing behaviour).
    let fail = Err(ScheduleError::ConfirmationFailed);
    for v in Vector::all() {
        let inp = Inputs::from(&v);
        let ks = inp.derive().unwrap();
        let ck = ks.confirmation();
        let mac = ck.mac(&inp.th).unwrap();
        for bit in 0..mac.len() * 8 {
            let mut bad = mac.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(ck.verify(&inp.th, &bad), fail, "bit {bit}");
        }
        for n in 0..mac.len() {
            assert_eq!(ck.verify(&inp.th, &mac[..n]), fail, "length {n}");
        }
        for extra in [&[0u8][..], &[0xff], &mac[..]] {
            let longer = [&mac[..], extra].concat();
            assert_eq!(ck.verify(&inp.th, &longer), fail, "+{}", extra.len());
        }
        assert_eq!(ck.verify(&inp.th, &mac), Ok(()));
    }
}

#[test]
fn confirmation_mac_of_the_other_suite_is_rejected() {
    // Regression pin: each suite's key rejects the other suite's MAC, whole or cut to length.
    let fail = Err(ScheduleError::ConfirmationFailed);
    let vs = Vector::all();
    let (a, b) = (Inputs::from(&vs[0]), Inputs::from(&vs[1]));
    let (ka, kb) = (a.derive().unwrap(), b.derive().unwrap());
    let mac_a = ka.confirmation().mac(&a.th).unwrap();
    let mac_b = kb.confirmation().mac(&b.th).unwrap();
    assert_eq!(ka.confirmation().verify(&a.th, &mac_b), fail);
    assert_eq!(ka.confirmation().verify(&a.th, &mac_b[..mac_a.len()]), fail);
    let padded = [&mac_a[..], &[0u8; 16][..]].concat();
    assert_eq!(kb.confirmation().verify(&b.th, &mac_a), fail);
    assert_eq!(kb.confirmation().verify(&b.th, &padded), fail);
    // Same transcript bytes, other suite: SHA-384 th cut to 32 bytes under suite 1.
    assert_eq!(ka.confirmation().verify(&b.th[..32], &mac_b[..32]), fail);
}
