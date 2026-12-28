//! v2 suite registry (L21): wire ids, parsing, sizes and the default allowed
//! list, checked through the public API against the real encoded sizes.

use latticeshield_crypto::kex::{server_key_share, ClientKeyShare};
use latticeshield_crypto::suite::{
    HashAlgorithm, SignatureAlgorithm, SuiteError, SuiteId, DEFAULT_ALLOWED_SUITES,
};
use rand_core::OsRng;

/// FIPS 204 table 2: ML-DSA-65 public key and signature sizes (the real encoded
/// sizes are checked against the registry in `v2_signatures.rs`).
const FIPS204_MLDSA65_VK_LEN: usize = 1952;
const FIPS204_MLDSA65_SIG_LEN: usize = 3309;
/// FIPS 204 table 2: ML-DSA-87 public key and signature sizes. The ML-DSA-87
/// backend arrives in T4.1b; until then the registry is pinned to the standard.
const FIPS204_MLDSA87_VK_LEN: usize = 2592;
const FIPS204_MLDSA87_SIG_LEN: usize = 4627;

#[test]
fn wire_ids_are_exactly_the_two_l21_suites_big_endian() {
    assert_eq!(SuiteId::ALL.len(), 2);
    assert_eq!(SuiteId::X25519MlKem768.wire_id(), 0x0001);
    assert_eq!(SuiteId::P384MlKem1024.wire_id(), 0x0002);
    assert_eq!(SuiteId::X25519MlKem768.to_wire_bytes(), [0x00, 0x01]);
    assert_eq!(SuiteId::P384MlKem1024.to_wire_bytes(), [0x00, 0x02]);
    for suite in SuiteId::ALL {
        assert_eq!(SuiteId::from_wire_id(suite.wire_id()), Ok(suite));
        assert_eq!(SuiteId::from_wire_bytes(suite.to_wire_bytes()), Ok(suite));
    }
}

#[test]
fn unknown_suite_ids_are_rejected_with_typed_error() {
    for id in [0x0000u16, 0x0003, 0x0100, 0x0200, 0xFFFF] {
        assert_eq!(SuiteId::from_wire_id(id), Err(SuiteError::UnknownSuite(id)));
        assert_eq!(
            SuiteId::from_wire_bytes(id.to_be_bytes()),
            Err(SuiteError::UnknownSuite(id))
        );
    }
    // A little-endian reading of 0x0002 must not be accepted as suite 2.
    assert_eq!(
        SuiteId::from_wire_bytes([0x02, 0x00]),
        Err(SuiteError::UnknownSuite(0x0200))
    );
    assert_eq!(
        SuiteError::UnknownSuite(0x0003).to_string(),
        "unknown suite id 0x0003"
    );
}

#[test]
fn only_wire_ids_1_and_2_parse_across_the_whole_u16_range() {
    let mut accepted = Vec::new();
    for id in 0..=u16::MAX {
        match SuiteId::from_wire_id(id) {
            Ok(suite) => {
                assert_eq!(suite.wire_id(), id);
                accepted.push(id);
            }
            Err(e) => assert_eq!(e, SuiteError::UnknownSuite(id)),
        }
    }
    assert_eq!(accepted, vec![0x0001, 0x0002]);
}

#[test]
fn default_allowed_list_is_exactly_suite_0x0002() {
    assert_eq!(DEFAULT_ALLOWED_SUITES, [SuiteId::P384MlKem1024]);
    let ids: Vec<u16> = DEFAULT_ALLOWED_SUITES.iter().map(|s| s.wire_id()).collect();
    assert_eq!(ids, vec![0x0002]);
}

#[test]
fn suite_0x0001_algorithms_and_signature_sizes() {
    let p = SuiteId::X25519MlKem768.params();
    assert_eq!(p.hash, HashAlgorithm::Sha256);
    assert_eq!(p.hash_output_len, 32);
    assert_eq!(p.signature, SignatureAlgorithm::MlDsa65);
    assert_eq!(p.signature_len, FIPS204_MLDSA65_SIG_LEN);
    assert_eq!(p.verifying_key_len, FIPS204_MLDSA65_VK_LEN);
}

#[test]
fn suite_0x0002_algorithms_and_signature_sizes() {
    let p = SuiteId::P384MlKem1024.params();
    assert_eq!(p.hash, HashAlgorithm::Sha384);
    assert_eq!(p.hash_output_len, 48);
    assert_eq!(p.signature, SignatureAlgorithm::MlDsa87);
    assert_eq!(p.signature_len, FIPS204_MLDSA87_SIG_LEN);
    assert_eq!(p.verifying_key_len, FIPS204_MLDSA87_VK_LEN);
}

#[test]
fn key_exchange_sizes_match_real_encodings_for_every_suite() {
    let expected = [
        (SuiteId::X25519MlKem768, 32, 32, 1184, 1088, 32),
        (SuiteId::P384MlKem1024, 97, 48, 1568, 1568, 32),
    ];
    for (suite, ecdh_pk, ecdh_ss, ek, ct, kem_ss) in expected {
        let p = suite.params();
        assert_eq!(
            (
                p.ecdh_public_key_len,
                p.ecdh_shared_secret_len,
                p.kem_encapsulation_key_len,
                p.kem_ciphertext_len,
                p.kem_shared_secret_len
            ),
            (ecdh_pk, ecdh_ss, ek, ct, kem_ss),
            "{suite:?} table"
        );

        let client = ClientKeyShare::generate(suite, &mut OsRng);
        assert_eq!(client.suite(), suite);
        assert_eq!(client.ecdh_public_key().len(), p.ecdh_public_key_len);
        assert_eq!(
            client.encapsulation_key().len(),
            p.kem_encapsulation_key_len
        );

        let (server, shared) = server_key_share(
            suite,
            client.ecdh_public_key(),
            client.encapsulation_key(),
            &mut OsRng,
        )
        .expect("honest key share");
        assert_eq!(server.suite(), suite);
        assert_eq!(server.ecdh_public_key().len(), p.ecdh_public_key_len);
        assert_eq!(server.ciphertext().len(), p.kem_ciphertext_len);
        assert_eq!(shared.ecdh().len(), p.ecdh_shared_secret_len);
        assert_eq!(shared.kem().len(), p.kem_shared_secret_len);
    }
}

/// One display name and one command-line spelling per signature algorithm.
#[test]
fn signature_algorithm_names() {
    use latticeshield_crypto::suite::SignatureAlgorithm as A;
    for (alg, name, cli) in [
        (A::MlDsa65, "ML-DSA-65", "ml-dsa-65"),
        (A::MlDsa87, "ML-DSA-87", "ml-dsa-87"),
    ] {
        assert_eq!(alg.name(), name);
        assert_eq!(alg.to_string(), name);
        assert_eq!(alg.cli_name(), cli);
        assert_eq!(cli.parse::<A>(), Ok(alg));
    }
    assert_eq!(A::ALL, [A::MlDsa65, A::MlDsa87]);
    let err = "MlDsa65".parse::<A>().unwrap_err();
    assert_eq!(
        err.to_string(),
        "unknown signature algorithm 'MlDsa65' (expected ml-dsa-65 or ml-dsa-87)"
    );
}

mod config_names {
    use latticeshield_crypto::suite::{
        parse_suite_list, suites_for_algorithm, SignatureAlgorithm, SuiteId, SuiteListError,
        UnknownSuiteName,
    };

    const ACCEPTED_MSG: &str = "(expected x25519-mlkem768 or p384-mlkem1024)";

    #[test]
    fn names_round_trip_through_display_and_from_str() {
        assert_eq!(SuiteId::X25519MlKem768.config_name(), "x25519-mlkem768");
        assert_eq!(SuiteId::P384MlKem1024.config_name(), "p384-mlkem1024");
        for s in SuiteId::ALL {
            assert_eq!(s.to_string(), s.config_name());
            assert_eq!(s.to_string().parse::<SuiteId>(), Ok(s));
        }
    }

    #[test]
    fn bad_names_are_rejected_listing_accepted_values() {
        for bad in [
            "aes-256",
            "P384-MLKEM1024",
            "",
            " p384-mlkem1024",
            "p384-mlkem1024 ",
        ] {
            let err = bad.parse::<SuiteId>().unwrap_err();
            assert_eq!(err, UnknownSuiteName(bad.to_string()));
            assert_eq!(
                err.to_string(),
                format!("unknown suite '{bad}' {ACCEPTED_MSG}")
            );
        }
    }

    #[test]
    fn list_helper_accepts_in_order_and_rejects_empty_and_duplicates() {
        assert_eq!(
            parse_suite_list(["p384-mlkem1024"]),
            Ok(vec![SuiteId::P384MlKem1024])
        );
        assert_eq!(
            parse_suite_list(["p384-mlkem1024", "x25519-mlkem768"]),
            Ok(vec![SuiteId::P384MlKem1024, SuiteId::X25519MlKem768])
        );
        let empty: [&str; 0] = [];
        let e = parse_suite_list(empty).unwrap_err();
        assert_eq!(e, SuiteListError::Empty);
        assert_eq!(
            e.to_string(),
            "suite list is empty (expected at least one of x25519-mlkem768, p384-mlkem1024)"
        );
        let e = parse_suite_list(["x25519-mlkem768", "x25519-mlkem768"]).unwrap_err();
        assert_eq!(e, SuiteListError::Duplicate(SuiteId::X25519MlKem768));
        assert_eq!(
            e.to_string(),
            "suite 'x25519-mlkem768' is listed more than once"
        );
        let e = parse_suite_list(["nope"]).unwrap_err();
        assert_eq!(e, SuiteListError::Unknown(UnknownSuiteName("nope".into())));
        assert_eq!(
            e.to_string(),
            format!("unknown suite 'nope' {ACCEPTED_MSG}")
        );
    }

    #[test]
    fn algorithm_helper_returns_exactly_matching_suites() {
        assert_eq!(
            suites_for_algorithm(SignatureAlgorithm::MlDsa65),
            vec![SuiteId::X25519MlKem768]
        );
        assert_eq!(
            suites_for_algorithm(SignatureAlgorithm::MlDsa87),
            vec![SuiteId::P384MlKem1024]
        );
    }
}
