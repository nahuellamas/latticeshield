//! Release signature files (`LSS1`) through the public `relsig` API.

use latticeshield_crypto::keyfile;
use latticeshield_crypto::relsig::{self, ReleaseSigError, SIGNATURE_FILE_LEN};
use latticeshield_crypto::sig::{self, SigningKey, VerifyingKey, CLOUD_COMMAND_CONTEXT};
use latticeshield_crypto::suite::SignatureAlgorithm::{MlDsa65, MlDsa87};
use rand_core::OsRng;

const FILE: &[u8] = b"aa11  latticeshield-linux\r\nbb22  latticeshield-macos \n";
/// magic 4 | algorithm 1 | key id 48.
const HEADER: usize = 53;

fn signed() -> (SigningKey, VerifyingKey, Vec<u8>) {
    let (sk, vk) = sig::generate(MlDsa87, &mut OsRng);
    let file = relsig::sign(&sk, FILE, &mut OsRng).unwrap();
    (sk, vk, file)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn layout_and_round_trip() {
    let (_, vk, s) = signed();
    assert_eq!(SIGNATURE_FILE_LEN, 4680);
    assert_eq!(s.len(), 4 + 1 + 48 + 4627);
    assert_eq!(&s[..4], b"LSS1");
    assert_eq!(s[4], 0x02);
    assert_eq!(hex(&s[5..HEADER]), keyfile::fingerprint(&vk));
    // The algorithm id is the one the key file uses.
    assert_eq!(s[4], keyfile::encode_verifying_key(&vk)[5]);
    // The body is a plain ML-DSA-87 signature of the exact bytes.
    let body = sig::Signature::from_bytes(MlDsa87, &s[HEADER..]).unwrap();
    assert_eq!(
        sig::verify(&vk, FILE, b"latticeshield-v2-release", &body),
        Ok(())
    );
    assert_eq!(relsig::verify(&vk, FILE, &s), Ok(()));
}

#[test]
fn the_exact_bytes_are_signed() {
    let (_, vk, s) = signed();
    let extended = [FILE, b"\n"].concat();
    let unix: Vec<u8> = FILE.iter().copied().filter(|b| *b != b'\r').collect();
    for other in [&FILE[..FILE.len() - 1], &extended, &unix, b""] {
        assert_eq!(
            relsig::verify(&vk, other, &s),
            Err(ReleaseSigError::Invalid)
        );
    }
}

#[test]
fn every_truncation_and_one_extra_byte_are_refused() {
    let (_, vk, s) = signed();
    let extended = [&s[..], &[0]].concat();
    for bad in (0..s.len()).map(|n| &s[..n]).chain([&extended[..]]) {
        assert_eq!(
            relsig::verify(&vk, FILE, bad),
            Err(ReleaseSigError::WrongLength(bad.len()))
        );
    }
}

#[test]
fn wrong_magic_is_refused() {
    let (_, vk, s) = signed();
    for i in 0..4 {
        let mut bad = s.clone();
        bad[i] ^= 1;
        assert_eq!(
            relsig::verify(&vk, FILE, &bad),
            Err(ReleaseSigError::BadMagic)
        );
    }
    // A key file given as the signature is not "a file of the wrong length".
    assert_eq!(
        relsig::verify(&vk, FILE, &keyfile::encode_verifying_key(&vk)),
        Err(ReleaseSigError::BadMagic)
    );
}

#[test]
fn every_other_algorithm_id_is_refused() {
    let (_, vk, s) = signed();
    for id in (0..=u8::MAX).filter(|id| *id != 0x02) {
        let mut bad = s.clone();
        bad[4] = id;
        assert_eq!(
            relsig::verify(&vk, FILE, &bad),
            Err(ReleaseSigError::UnsupportedAlgorithm(id))
        );
    }
    // Also at the length an ML-DSA-65 signature would give the file.
    let mut short = s[..HEADER + 3309].to_vec();
    short[4] = 0x01;
    assert_eq!(
        relsig::verify(&vk, FILE, &short),
        Err(ReleaseSigError::UnsupportedAlgorithm(0x01))
    );
}

#[test]
fn a_signature_by_another_key_is_reported_as_such() {
    let (_, vk, s) = signed();
    let (_, other) = sig::generate(MlDsa87, &mut OsRng);
    let wrong = ReleaseSigError::WrongKey {
        signer: keyfile::fingerprint(&vk),
        given: keyfile::fingerprint(&other),
    };
    assert_eq!(relsig::verify(&other, FILE, &s), Err(wrong.clone()));
    // Compared before verifying: the same answer for a tampered file.
    assert_eq!(relsig::verify(&other, b"tampered", &s), Err(wrong));
    // Renaming the signer to the given key does not make it that key's signature.
    let mut forged = relsig::sign(&sig::generate(MlDsa87, &mut OsRng).0, FILE, &mut OsRng).unwrap();
    forged[5..HEADER].copy_from_slice(&s[5..HEADER]);
    assert_eq!(
        relsig::verify(&vk, FILE, &forged),
        Err(ReleaseSigError::Invalid)
    );
}

#[test]
fn an_ml_dsa_65_key_is_refused_to_sign_and_to_verify() {
    let (_, _, s) = signed();
    let (sk65, vk65) = sig::generate(MlDsa65, &mut OsRng);
    assert_eq!(
        relsig::sign(&sk65, FILE, &mut OsRng),
        Err(ReleaseSigError::UnsupportedKey(MlDsa65))
    );
    assert_eq!(
        relsig::verify(&vk65, FILE, &s),
        Err(ReleaseSigError::UnsupportedKey(MlDsa65))
    );
}

#[test]
fn a_signature_of_another_role_in_a_release_file_is_refused() {
    let (sk, vk, s) = signed();
    let command = sig::sign(&sk, FILE, CLOUD_COMMAND_CONTEXT, &mut OsRng).unwrap();
    let forged = [&s[..HEADER], command.as_bytes()].concat();
    assert_eq!(
        relsig::verify(&vk, FILE, &forged),
        Err(ReleaseSigError::Invalid)
    );
}
