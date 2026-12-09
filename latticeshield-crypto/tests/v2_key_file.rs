//! Protocol v2 key file format and SHA-384 fingerprint through the public `keyfile` API.

use latticeshield_crypto::keyfile::{
    decode_signing_key, decode_verifying_key, encode_signing_key, encode_verifying_key,
    fingerprint, KeyFileError, KeyKind, HEADER_LEN, MAGIC,
};
use latticeshield_crypto::sig::{generate, VerifyingKey};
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
        assert_eq!(&sk_file[HEADER_LEN..], sk.as_bytes());
        let sk2 = decode_signing_key(&sk_file).unwrap();
        assert_eq!((sk2.algorithm(), sk2.as_bytes()), (alg, sk.as_bytes()));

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
                        _ if v == 0x01 || v == 0x02 => {
                            let other = if v == 0x01 {
                                SignatureAlgorithm::MlDsa65
                            } else {
                                SignatureAlgorithm::MlDsa87
                            };
                            let len = if kind_byte == 0x01 {
                                latticeshield_crypto::sig::signing_key_len(other)
                            } else {
                                latticeshield_crypto::sig::verifying_key_len(other)
                            };
                            Err(KeyFileError::WrongLength {
                                expected: len,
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

// Fixed key: NIST ACVP ML-DSA-87 keyGen tcId 51 (see tests/v2_signatures.rs for the source).
const KEYGEN_PK: &str = "305b403d0d357583ff2295503082d76b1786f5ed227420141692886788a0e0155b8f2a9f4169488af4a050c037c4be726bb865eb3c39b736968abc7686ff20fb00c06ccdf74a5ebd4219bed63b98bc1f41d86972b5c4fd94103e57043f1b41c96039d071966dd72e2121c22a6024fdfdc6fb7c50139b3ed15b5b478a94978c6bee0ad42aa07820a3e964b9b849d8763e8201d4f01d9c2b07a52e8681453b9f5fe4953e45cffd18ca8dad0b0fe087f15d3723b4e1818fc9ef2cd73d8f3835fc1714a6f13b3a222f3cdcbd253d0d6a78b54682c4ac6f1b6c840954872214e723fb52e2a89aacfa7caf4c3bcf7e518b8619bc4d485d712d707cef76cbc772c1ceb4cb2b52823b24a4556481f515391c5e645a31f38da1caf95c6d412c23a154fb0bcabddad0e6529d44aa6ab2f701c2a743f42244de019aba8083871fad8d7cc4beadaff66291fb54fe53cd10a85c0c20e9cdd919dcd5cbb44d1629c52da0079152647773bd33e9935e48dd1f9ec9b65b6d3b530273eb5bf8c4a2ec4fc306cddb5063190aac472b5241ad0c0767cd301b9e2586689bdfa59e8a06ec1f5fe6d5dea52ac1173c0cd432a94a337aa5b6169b3f81ec463107dd00b8d0870d4c5bd0dc6d3da1e88deb419775bccb247e057f9f70a0f5cd4aee6f5b353c7258214dd924c43cddd90106c40b2cacf12a67461a8ed2a88ed89aed01a57b338e47609380efab8e7da0dd166ee2e1bbcfa4fbfdaac0dff9373936ab03d17af0f7a92c88e21aa5f82b7f7a45880ec276f72d106ec3bbacb7ab8e85a1c653e3fdf40d836dfd5054f3560f976a842bf0c448c2d111b8b67a794de4c0a12eaab3bc8ff695a5f1e40e80a24e95e85d92f7ad4f0ecd8c565453eea7d70d1291c4608881a9f06e688d326cc9dd5b5b23cd66a3a6a22d22adcd4f6ef1bc6df7df95e8306e5a997cdc5855ccd19fd5446a4ecb52d431240e5c4540fff81199ef4cfffe03c47a91f99721d145366c2bc52e80611c303d0afad9159f788a8bc7ccddaf9793d3ddcd38624e0864e01579079727020a372a48b65232a33e83be838124682349407550f42ed8c82db1c6be6db66218d85b5e1e5b2278d0fe23234fd5f1186cf7340f6b63aa6c00ec9cd107683097d691ecb1f06910738758a7720b2b7dda82a6708fc816bedbb575002897a33bc72d457f5a7f5172a6da2d411a4048af1ccbe8c147f140e5bdf07712bdb3c92af593d54a7f5a9a77b8749d80300d22b4a012d7b3738ad2f117dc4473df33ded75bd3347f37e024bac19614b27c2d659d0d62e5fc14fb0ded899e8e727ebdb7b391e55f867aa05e18af8dd8df50bbf3068683c2bf0eb776dc2fd5d1bdb43986e4ec35c9b350b3aeed52acba8bbaf2e6afe4860c428a64a4665c48aef473ba3d2b515660f38d9d553437dfd1824e96d3e0be06a4b2305240779b861efc33a4f122c9a92ab8bda85279b395b59b35574f2bf9feef5c4a7f14b9d9f986df7f5f2f37f457436763392c74f048a53b2b19e59c332f5a8c616fac0ce9e5fd4683f1775a2fec29da360daf975bd7664f455e7456b78b74a8fa490cfed43d58201e571e18de76fdfad34f604b8cfa2b98c7729188b183f2327d4517c245f5763b7b29f12c599150225ce94d23ec90fafdd5de65ccdb40eeb7491977a0970312a319ce02f2b395822c04423c378219817eaabc53fe7d7751bfe4d5bf0a52fdbe3d1b155b699636132c0889ae975fa61bd844e3ead315e98e1dfa8b2a861588d3f8fa0c3960452fc00680eb17431546b438d27de5c20ee7a2f574e88029464e08d998143ab37d2e7ecb1eaa4382a4d93491e22b2f0fe15812360f70e88127b73998c685712aac08ddb608d2f7adf8e1619f177f89e28d36e63974607cbde77ff5452abfa0cf7aae5caa06ab424530ceca714b93614852da8c6bde5179730f8eecbdcf94dea7b617e2244935713cde8835672d903138a5cd2f5227809605ba041b7b502c11aaab701b90dcbb2ea08bb2719fd76ef19e623673dc91ef7245f748f60be0006202efa20af6ba23d76d3f9a67cd539153d02b0eb8ef2a81a180cced191167a52bb2eee6f02f035a2b40a2bcc5c511f8350b504ff3018b48ba876e56d3cd9eef35d16d15a3ff9599835ecb1952af0fdfcae4b9ca5ee7daded934c99d46bdd2656d6aabe6381a77033025702bbf435143a78b447c8f9abf65ac996083c7ee1096ec4b50fe616128087574b3e5fa88ba50f40ef44d1f43fe1ca944ad9a625a4ba74cb465e4bdd5f607a6bf0eec4a2c6704911c308c453d8c2948bb1b5af5062027fc4a941592665fc156eabb2e04f59385805804668541532624ff252a877e27f7ddaf2dc5f8bb9303efc1860a34e02156c03004a20dcbbed1e065bdba17ac37a6c833e87a3bafbbc2394c342748f50892e32057a7a849376ef2c917bf9cc3613d9e5f7844ac6b3ccbaed317aae30d8e26addcc742e3b7f33c7db64996143e4ca71b09f540fdd835c8a0cf7bdb64fc6e5a0d065e96ed852d2ead25f9e01ba24f4a9a71560900a57923244ad1f5a7089a2cc50dd5fac0d78d89f988e2242c171c792c2c2496e0c29c35dc0c1a085de815af5e5011718ec492e57a6efad95cfe2b7be0fa7ac25c5891973bb98f8d32bdaed2d305a6918c9ac4fa971002557f569cb30f15fd6ebd95adb7615374653fdb990059f5bd9c23623d3e770b51353e5dd84c5a1d9fc5a92afdfe26951b3341c8b9792c9f62ecdfdae437a3cc0f4e4716bcd968b54bb6a5d6888b499e842ef79bd242c0ad327e54fae0e15e5b33fc777bd389cf78b4f74a5cf81492b1a5d070981149df66512534fbf51e9581b5b01928882d3a8ce66dffa7a47764e8c22437e5a35431cce262c3e2809c906f96de57d4961ab8e776ea1798b51764cdeb287ef63f7b2a586dcf155ad4dcef57f0b49ea8bae8bc5ddd23c7433646618585c57c0d86e45e5d17acf1de5828197616c3e41c419abda8e14fb7899b4c5b41fdc7264aa89194f154abb48855a7d9fe62872a26fbeffea08b15993d70d1e4b1472b6399b7d4db8362d73d6fb01e5bf0dabee8b2b6d2f35be21d5f29c708ebcfd06c0d41b51f228f06175f3060a4262314d22d26bfc7b24388180301589dd41671322a46312d134a174cedabd9fef6ac3364972a5cb364d71ddaaf5e7a4d37d517fee094e5a0b34a3c4df9a89c2928ae6201c4e966f902ba1a9e3dfc4e05437d56ced090381a55a473e2900e10027128766a56151afcda276ab13b58b93c6ec0640f2a5d531c2a6dceaf8093b497949926d4475d5a8988e54ef45d762cecce9891f131e65920b7646fc017daad55c73ecce23087dfb59781fc3e6fc5418a2a3aeec9c193b387f08961b776ca80beadd889df7eab54c9798fd33ec7c0340707d40b846933e7f7487e20906005fe401982be6940efcc15a3b0bdcabcfd82fa96b57fdc805e4a88614a009f29d5193dffaf05965caff414ed09d4b075add758e25a4750fbc9c88266f89a4dfcc7209be62ec9f03b383ddef1d3de1e3f909ea7b54f4b43def2afeeaddba571234f3894f5053bb1f113fb3792e68eb2e65cb4e3c472f43133b10d0f9f59952352887539d431b620af256745f835a7f606f71e7b2e771522e2c085b283612686fa9ac88cca7589d6";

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
    assert_eq!(
        err.to_string(),
        "key file body is 4033 bytes, expected 4032"
    );
    assert_eq!(
        KeyFileError::BadMagic.to_string(),
        "not a LatticeShield v2 key file (missing header); regenerate the key"
    );
}

// ── decode_key_pair: decode both files and run sig::check_key_pair ───────

use latticeshield_crypto::keyfile::decode_key_pair;
use latticeshield_crypto::sig::SigningKey;

#[test]
fn key_pair_helper_accepts_a_matching_pair() {
    for (alg, _) in ALGS {
        let (sk, vk) = generate(alg, &mut OsRng);
        let (sk2, vk2) =
            decode_key_pair(&encode_signing_key(&sk), &encode_verifying_key(&vk)).unwrap();
        assert_eq!(
            (sk2.as_bytes(), vk2.as_bytes()),
            (sk.as_bytes(), vk.as_bytes())
        );
    }
}

#[test]
fn key_pair_helper_rejects_a_mismatched_pair() {
    for (alg, _) in ALGS {
        let (sk, _) = generate(alg, &mut OsRng);
        let (_, vk) = generate(alg, &mut OsRng);
        let r = decode_key_pair(&encode_signing_key(&sk), &encode_verifying_key(&vk));
        assert_eq!(r.map(|_| ()), Err(KeyFileError::KeyPairMismatch));
    }
}

#[test]
fn key_pair_helper_rejects_a_garbage_signing_key() {
    for (alg, _) in ALGS {
        let (sk, vk) = generate(alg, &mut OsRng);
        let garbage = SigningKey::from_bytes(alg, &vec![0x55; sk.as_bytes().len()]).unwrap();
        let r = decode_key_pair(&encode_signing_key(&garbage), &encode_verifying_key(&vk));
        assert_eq!(r.map(|_| ()), Err(KeyFileError::KeyPairMismatch));
    }
}

#[test]
fn key_pair_helper_rejects_mixed_algorithms_and_bad_files() {
    let (sk65, vk65) = generate(SignatureAlgorithm::MlDsa65, &mut OsRng);
    let (sk87, vk87) = generate(SignatureAlgorithm::MlDsa87, &mut OsRng);
    let mixed = Err(KeyFileError::AlgorithmMismatch);
    let r = decode_key_pair(&encode_signing_key(&sk65), &encode_verifying_key(&vk87));
    assert_eq!(r.map(|_| ()), mixed);
    let r = decode_key_pair(&encode_signing_key(&sk87), &encode_verifying_key(&vk65));
    assert_eq!(r.map(|_| ()), mixed);
    // File errors pass through unchanged, signing file first.
    let r = decode_key_pair(&[], &encode_verifying_key(&vk65));
    assert_eq!(r.map(|_| ()), Err(KeyFileError::Truncated));
    let r = decode_key_pair(&encode_signing_key(&sk65), &encode_signing_key(&sk65));
    assert_eq!(
        r.map(|_| ()),
        Err(KeyFileError::WrongKind {
            expected: KeyKind::Verifying,
            found: KeyKind::Signing
        })
    );
}
