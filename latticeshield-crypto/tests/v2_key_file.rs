//! Protocol v2 key file format and SHA-384 fingerprint through the public `keyfile` API.

use latticeshield_crypto::keyfile::decode_key_pair;
use latticeshield_crypto::keyfile::{
    decode_signing_key, decode_verifying_key, encode_signing_key, encode_verifying_key,
    fingerprint, KeyFileError, KeyKind, HEADER_LEN, MAGIC,
};
use latticeshield_crypto::sig::{
    generate, sign, verify, VerifyingKey, SEED_LEN, SERVER_HELLO_CONTEXT,
};
use latticeshield_crypto::suite::SignatureAlgorithm;
use rand_core::OsRng;

const ALGS: [(SignatureAlgorithm, u8); 2] = [
    (SignatureAlgorithm::MlDsa65, 0x01),
    (SignatureAlgorithm::MlDsa87, 0x02),
];

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn header_constants() {
    assert_eq!(&MAGIC, b"LSK2");
    assert_eq!(HEADER_LEN, 6);
}

#[test]
fn round_trip_for_every_kind_and_algorithm() {
    for (alg, id) in ALGS {
        let (sk, vk) = generate(alg, &mut OsRng);
        let sk_file = encode_signing_key(&sk);
        assert_eq!(sk_file[..HEADER_LEN], [b'L', b'S', b'K', b'2', 0x01, id]);
        // The signing-key body is the 32-byte seed, for both algorithms.
        assert_eq!(sk_file.len(), HEADER_LEN + 32);
        assert_eq!(&sk_file[HEADER_LEN..], sk.seed());
        let sk2 = decode_signing_key(&sk_file).unwrap();
        assert_eq!((sk2.algorithm(), sk2.seed()), (alg, sk.seed()));
        assert_eq!(sk2.verifying_key(), vk);
        let sig = sign(&sk2, b"msg", SERVER_HELLO_CONTEXT, &mut OsRng).unwrap();
        assert_eq!(verify(&vk, b"msg", SERVER_HELLO_CONTEXT, &sig), Ok(()));

        let vk_file = encode_verifying_key(&vk);
        assert_eq!(vk_file[..HEADER_LEN], [b'L', b'S', b'K', b'2', 0x02, id]);
        assert_eq!(&vk_file[HEADER_LEN..], vk.as_bytes());
        assert_eq!(decode_verifying_key(&vk_file).unwrap(), vk);
    }
}

#[test]
fn each_rejection_has_its_own_error() {
    let (sk, vk) = generate(SignatureAlgorithm::MlDsa65, &mut OsRng);
    let good = encode_verifying_key(&vk);
    let with = |i: usize, b: u8| {
        let mut f = good.clone();
        f[i] = b;
        f
    };

    // A headerless (v1) key file is rejected as bad magic.
    assert_eq!(
        decode_verifying_key(vk.as_bytes()),
        Err(KeyFileError::BadMagic)
    );
    assert_eq!(
        decode_verifying_key(&with(0, b'X')),
        Err(KeyFileError::BadMagic)
    );
    assert_eq!(
        decode_verifying_key(&with(4, 0x00)),
        Err(KeyFileError::UnknownKind(0x00))
    );
    assert_eq!(
        decode_verifying_key(&with(4, 0x03)),
        Err(KeyFileError::UnknownKind(0x03))
    );
    assert_eq!(
        decode_verifying_key(&with(5, 0x00)),
        Err(KeyFileError::UnknownAlgorithm(0x00))
    );
    assert_eq!(
        decode_verifying_key(&with(5, 0x03)),
        Err(KeyFileError::UnknownAlgorithm(0x03))
    );
    assert_eq!(
        decode_signing_key(&good).map(|_| ()),
        Err(KeyFileError::WrongKind {
            expected: KeyKind::Signing,
            found: KeyKind::Verifying
        })
    );
    assert_eq!(
        decode_verifying_key(&encode_signing_key(&sk)),
        Err(KeyFileError::WrongKind {
            expected: KeyKind::Verifying,
            found: KeyKind::Signing
        })
    );
    // The header says ML-DSA-87 but the body is an ML-DSA-65 key.
    assert_eq!(
        decode_verifying_key(&with(5, 0x02)),
        Err(KeyFileError::WrongLength {
            expected: 2592,
            actual: 1952
        })
    );
    let mut long = good.clone();
    long.push(0);
    assert_eq!(
        decode_verifying_key(&long),
        Err(KeyFileError::WrongLength {
            expected: 1952,
            actual: 1953
        })
    );
}

#[test]
fn every_prefix_and_every_header_byte_value_gives_the_expected_error() {
    // Pins existing behaviour.
    for (alg, _) in ALGS {
        let (sk, vk) = generate(alg, &mut OsRng);
        let vk_file = encode_verifying_key(&vk);
        let sk_file = encode_signing_key(&sk).to_vec();
        for (file, kind) in [(&vk_file, KeyKind::Verifying), (&sk_file, KeyKind::Signing)] {
            let decode = |b: &[u8]| match kind {
                KeyKind::Verifying => decode_verifying_key(b).map(|_| ()),
                KeyKind::Signing => decode_signing_key(b).map(|_| ()),
            };
            assert_eq!(decode(file), Ok(()));
            for n in 0..file.len() {
                let expected = if n < HEADER_LEN {
                    KeyFileError::Truncated
                } else {
                    KeyFileError::WrongLength {
                        expected: file.len() - HEADER_LEN,
                        actual: n - HEADER_LEN,
                    }
                };
                assert_eq!(
                    decode(&file[..n]),
                    Err(expected),
                    "{alg:?} {kind:?} len {n}"
                );
            }
            let kind_byte = file[4];
            for pos in 0..HEADER_LEN {
                for v in 0..=255u8 {
                    let mut f = file.clone();
                    f[pos] = v;
                    let expected = match pos {
                        _ if v == file[pos] => Ok(()),
                        0..=3 => Err(KeyFileError::BadMagic),
                        4 if v == 0x01 || v == 0x02 => Err(KeyFileError::WrongKind {
                            expected: kind,
                            found: if v == 0x01 {
                                KeyKind::Signing
                            } else {
                                KeyKind::Verifying
                            },
                        }),
                        4 => Err(KeyFileError::UnknownKind(v)),
                        // Both algorithms use a 32-byte seed: the other id is a valid signing-key file.
                        _ if (v == 0x01 || v == 0x02) && kind_byte == 0x01 => Ok(()),
                        _ if v == 0x01 || v == 0x02 => {
                            let other = if v == 0x01 {
                                SignatureAlgorithm::MlDsa65
                            } else {
                                SignatureAlgorithm::MlDsa87
                            };
                            Err(KeyFileError::WrongLength {
                                expected: latticeshield_crypto::sig::verifying_key_len(other),
                                actual: file.len() - HEADER_LEN,
                            })
                        }
                        _ => Err(KeyFileError::UnknownAlgorithm(v)),
                    };
                    assert_eq!(decode(&f), expected, "{alg:?} {kind:?} byte {pos} = {v}");
                }
            }
        }
    }
}

#[test]
fn truncated_empty_and_oversized_inputs_never_panic() {
    let (sk, vk) = generate(SignatureAlgorithm::MlDsa87, &mut OsRng);
    for file in [encode_verifying_key(&vk), encode_signing_key(&sk).to_vec()] {
        for n in 0..file.len() {
            let v = decode_verifying_key(&file[..n]);
            let s = decode_signing_key(&file[..n]).map(|_| ());
            if n < HEADER_LEN {
                assert_eq!(v, Err(KeyFileError::Truncated), "len {n}");
                assert_eq!(s, Err(KeyFileError::Truncated), "len {n}");
            } else {
                assert!(v.is_err() && s.is_err(), "len {n}");
            }
        }
    }
    let mut huge = encode_verifying_key(&vk);
    huge.resize(1 << 20, 0xff);
    assert_eq!(
        decode_verifying_key(&huge),
        Err(KeyFileError::WrongLength {
            expected: 2592,
            actual: (1 << 20) - HEADER_LEN
        })
    );
    assert_eq!(
        decode_signing_key(&[]).map(|_| ()),
        Err(KeyFileError::Truncated)
    );
}

// Fixed keys: NIST ACVP ML-DSA keyGen vectors (see tests/v2_signatures.rs for the source).
#[allow(dead_code)]
mod acvp {
    include!("vectors/acvp_mldsa.rs");
}
use acvp::*;

#[test]
fn pinned_verifying_key_file_and_fingerprint() {
    let pk = hex(KEYGEN_PK);
    let vk = VerifyingKey::from_bytes(SignatureAlgorithm::MlDsa87, &pk).unwrap();
    let mut expected = vec![0x4c, 0x53, 0x4b, 0x32, 0x02, 0x02];
    expected.extend_from_slice(&pk);
    assert_eq!(encode_verifying_key(&vk), expected);
    assert_eq!(decode_verifying_key(&expected).unwrap(), vk);
    // SHA-384 over the encoded verifying-key file (header included), lowercase hex.
    assert_eq!(
        fingerprint(&vk),
        "5985003be1dc9ac0a54a5b6cd2262b7bad1282e371d9a89fa8e30a9c6d756fee5a0c982e5e09ef3c87229aa5950eacf7"
    );
}

#[test]
fn errors_and_debug_carry_no_key_bytes() {
    let (sk, _) = generate(SignatureAlgorithm::MlDsa65, &mut OsRng);
    let mut file = encode_signing_key(&sk).to_vec();
    file.push(0);
    let err = decode_signing_key(&file).map(|_| ()).unwrap_err();
    assert_eq!(err.to_string(), "key file body is 33 bytes, expected 32");
    assert_eq!(
        KeyFileError::BadMagic.to_string(),
        "not a LatticeShield v2 key file (missing header); regenerate the key"
    );
}

// ── Signing-key files hold the 32-byte ML-DSA seed ───────────────────────

fn signing_file(id: u8, seed: &[u8]) -> Vec<u8> {
    [&[0x4c, 0x53, 0x4b, 0x32, 0x01, id][..], seed].concat()
}

#[test]
fn pinned_signing_key_files_give_the_acvp_keygen_public_key() {
    let cases = [
        (
            SignatureAlgorithm::MlDsa65,
            0x01,
            KEYGEN65_SEED,
            KEYGEN65_PK,
        ),
        (SignatureAlgorithm::MlDsa87, 0x02, KEYGEN_SEED, KEYGEN_PK),
    ];
    for (alg, id, seed, pk) in cases {
        let file = signing_file(id, &hex(seed));
        assert_eq!(file.len(), HEADER_LEN + SEED_LEN);
        let sk = decode_signing_key(&file).unwrap();
        assert_eq!(sk.algorithm(), alg);
        assert_eq!(sk.verifying_key().as_bytes(), hex(pk));
        assert_eq!(&encode_signing_key(&sk)[..], &file[..]);
        let vk_file = encode_verifying_key(&VerifyingKey::from_bytes(alg, &hex(pk)).unwrap());
        let (sk2, vk2) = decode_key_pair(&file, &vk_file).unwrap();
        assert_eq!(
            (sk2.seed()[..].to_vec(), vk2.as_bytes()),
            (hex(seed), &hex(pk)[..])
        );
    }
}

#[test]
fn every_32_byte_body_gives_a_working_pair() {
    let mut random = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut OsRng, &mut random);
    for (alg, id) in ALGS {
        for seed in [[0u8; 32], [0xff; 32], random] {
            let sk = decode_signing_key(&signing_file(id, &seed)).unwrap();
            assert_eq!((sk.algorithm(), sk.seed()), (alg, &seed[..]));
            let vk = sk.verifying_key();
            let (_, vk2) =
                decode_key_pair(&signing_file(id, &seed), &encode_verifying_key(&vk)).unwrap();
            assert_eq!(vk2, vk);
            let sig = sign(&sk, b"msg", SERVER_HELLO_CONTEXT, &mut OsRng).unwrap();
            assert_eq!(verify(&vk, b"msg", SERVER_HELLO_CONTEXT, &sig), Ok(()));
        }
    }
}

#[test]
fn signing_key_bodies_of_any_other_length_are_rejected() {
    for (_, id) in ALGS {
        for n in [0, 31, 33, 4032, 4896] {
            let file = signing_file(id, &vec![0x11; n]);
            assert_eq!(
                decode_signing_key(&file).map(|_| ()),
                Err(KeyFileError::WrongLength {
                    expected: 32,
                    actual: n
                }),
                "id {id} len {n}"
            );
            let (_, vk) = generate(SignatureAlgorithm::MlDsa65, &mut OsRng);
            assert_eq!(
                decode_key_pair(&file, &encode_verifying_key(&vk)).map(|_| ()),
                Err(KeyFileError::WrongLength {
                    expected: 32,
                    actual: n
                })
            );
        }
    }
}

// ── decode_key_pair: the verifying key derived from the seed must equal the file ──

#[test]
fn key_pair_accepts_a_matching_pair() {
    for (alg, _) in ALGS {
        let (sk, vk) = generate(alg, &mut OsRng);
        let (sk2, vk2) =
            decode_key_pair(&encode_signing_key(&sk), &encode_verifying_key(&vk)).unwrap();
        assert_eq!((sk2.seed(), &vk2), (sk.seed(), &vk));
        assert_eq!(sk2.verifying_key(), vk2);
    }
}

#[test]
fn key_pair_rejects_a_verifying_key_from_another_seed() {
    for (alg, _) in ALGS {
        let (sk, _) = generate(alg, &mut OsRng);
        let (_, vk) = generate(alg, &mut OsRng);
        let r = decode_key_pair(&encode_signing_key(&sk), &encode_verifying_key(&vk));
        assert_eq!(r.map(|_| ()), Err(KeyFileError::KeyPairMismatch));
    }
}

#[test]
fn key_pair_rejects_a_one_bit_flip_anywhere_in_the_seed() {
    // 256 key expansions per algorithm; no signing or verification.
    for (alg, _) in ALGS {
        let (sk, vk) = generate(alg, &mut OsRng);
        let good = encode_signing_key(&sk).to_vec();
        let vk_file = encode_verifying_key(&vk);
        for bit in 0..SEED_LEN * 8 {
            let mut f = good.clone();
            f[HEADER_LEN + bit / 8] ^= 1 << (bit % 8);
            let r = decode_key_pair(&f, &vk_file);
            assert_eq!(
                r.map(|_| ()),
                Err(KeyFileError::KeyPairMismatch),
                "{alg:?} bit {bit}"
            );
        }
    }
}

#[test]
fn key_pair_rejects_a_one_bit_flip_in_the_verifying_key() {
    for (alg, _) in ALGS {
        let (sk, vk) = generate(alg, &mut OsRng);
        let sk_file = encode_signing_key(&sk);
        let good = encode_verifying_key(&vk);
        let body = good.len() - HEADER_LEN;
        for pos in [0, 1, 31, 32, 33, body / 2, body - 1] {
            for bit in [0, 7] {
                let mut f = good.clone();
                f[HEADER_LEN + pos] ^= 1 << bit;
                assert_eq!(
                    decode_key_pair(&sk_file, &f).map(|_| ()),
                    Err(KeyFileError::KeyPairMismatch),
                    "{alg:?} byte {pos} bit {bit}"
                );
            }
        }
    }
}

#[test]
fn key_pair_rejects_mixed_algorithms_swapped_arguments_and_v1_files() {
    let (sk65, vk65) = generate(SignatureAlgorithm::MlDsa65, &mut OsRng);
    let (sk87, vk87) = generate(SignatureAlgorithm::MlDsa87, &mut OsRng);
    let mixed = Err(KeyFileError::AlgorithmMismatch);
    let r = decode_key_pair(&encode_signing_key(&sk65), &encode_verifying_key(&vk87));
    assert_eq!(r.map(|_| ()), mixed);
    let r = decode_key_pair(&encode_signing_key(&sk87), &encode_verifying_key(&vk65));
    assert_eq!(r.map(|_| ()), mixed);
    // Swapped arguments: the first file must be a signing-key file.
    let r = decode_key_pair(&encode_verifying_key(&vk65), &encode_signing_key(&sk65));
    assert_eq!(
        r.map(|_| ()),
        Err(KeyFileError::WrongKind {
            expected: KeyKind::Signing,
            found: KeyKind::Verifying
        })
    );
    let r = decode_key_pair(&encode_signing_key(&sk65), &encode_signing_key(&sk65));
    assert_eq!(
        r.map(|_| ()),
        Err(KeyFileError::WrongKind {
            expected: KeyKind::Verifying,
            found: KeyKind::Signing
        })
    );
    // v1 headerless files: raw seed and raw verifying key.
    let r = decode_key_pair(sk65.seed(), &encode_verifying_key(&vk65));
    assert_eq!(r.map(|_| ()), Err(KeyFileError::BadMagic));
    let r = decode_key_pair(&encode_signing_key(&sk65), vk65.as_bytes());
    assert_eq!(r.map(|_| ()), Err(KeyFileError::BadMagic));
    let r = decode_key_pair(&[], &encode_verifying_key(&vk65));
    assert_eq!(r.map(|_| ()), Err(KeyFileError::Truncated));
}

// ── Regression pins from the T4.1d verification (existing behaviour) ─────

#[test]
fn extreme_seeds_round_trip_through_encode_and_decode() {
    for (alg, id) in ALGS {
        for seed in [[0u8; 32], [0xff; 32]] {
            let sk = decode_signing_key(&signing_file(id, &seed)).unwrap();
            let file = encode_signing_key(&sk);
            assert_eq!(&file[..], &signing_file(id, &seed)[..]);
            let vk = sk.verifying_key();
            let (sk2, vk2) = decode_key_pair(&file, &encode_verifying_key(&vk)).unwrap();
            assert_eq!((sk2.algorithm(), sk2.seed(), &vk2), (alg, &seed[..], &vk));
            let sig = sign(&sk2, b"msg", SERVER_HELLO_CONTEXT, &mut OsRng).unwrap();
            assert_eq!(verify(&vk2, b"msg", SERVER_HELLO_CONTEXT, &sig), Ok(()));
        }
    }
}

#[test]
fn huge_and_old_expanded_signing_bodies_give_the_length_error() {
    for (_, id) in ALGS {
        for n in [16 << 20, 4032, 4896] {
            assert_eq!(
                decode_signing_key(&signing_file(id, &vec![0x22; n])).map(|_| ()),
                Err(KeyFileError::WrongLength {
                    expected: 32,
                    actual: n
                }),
                "id {id} len {n}"
            );
        }
    }
}

#[test]
fn same_seed_under_the_other_algorithm_id_is_an_algorithm_mismatch() {
    for ((alg, _), (_, other_id)) in [(ALGS[0], ALGS[1]), (ALGS[1], ALGS[0])] {
        let (sk, vk) = generate(alg, &mut OsRng);
        let file = signing_file(other_id, sk.seed());
        assert_eq!(
            decode_key_pair(&file, &encode_verifying_key(&vk)).map(|_| ()),
            Err(KeyFileError::AlgorithmMismatch),
            "{alg:?}"
        );
    }
}
