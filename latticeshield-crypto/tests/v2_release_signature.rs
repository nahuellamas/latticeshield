//! Release signature files (`LSS1`) through the public `relsig` API.

use latticeshield_crypto::keyfile;
use latticeshield_crypto::relsig::{self, ReleaseSigError};
use latticeshield_crypto::sig::{
    self, Signature, SigningKey, VerifyingKey, BRIDGE_HEARTBEAT_CONTEXT, BRIDGE_REGISTER_CONTEXT,
    CLIENT_AUTH_CONTEXT, CLOUD_COMMAND_CONTEXT, CLOUD_REGISTER_CONTEXT, RELEASE_CONTEXT,
    SERVER_HELLO_CONTEXT,
};
use latticeshield_crypto::suite::SignatureAlgorithm::{MlDsa65, MlDsa87};
use rand_core::OsRng;

const FILE: &[u8] = b"aa11  latticeshield-linux\r\nbb22  latticeshield-macos \n";
const TAG: &str = "v0.5.0";
/// Offsets: magic 4 | algorithm 1 | key id 48 | tag length 1 | tag | signature.
const TAG_LEN_AT: usize = 53;
const BODY_AT: usize = 54 + TAG.len();

fn signed() -> (SigningKey, VerifyingKey, Vec<u8>) {
    let (sk, vk) = sig::generate(MlDsa87, &mut OsRng);
    let file = relsig::sign(&sk, TAG, FILE, &mut OsRng).unwrap();
    (sk, vk, file)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `tag length | tag | file`, written out here independently of the code under test.
fn message(tag: &str, file: &[u8]) -> Vec<u8> {
    [&[tag.len() as u8], tag.as_bytes(), file].concat()
}

#[test]
fn layout_and_round_trip() {
    let (sk, vk, s) = signed();
    assert_eq!(s.len(), 54 + 6 + 4627);
    assert_eq!(&s[..4], b"LSS1");
    assert_eq!(s[4], 0x02);
    assert_eq!(hex(&s[5..TAG_LEN_AT]), keyfile::fingerprint(&vk));
    assert_eq!(&s[TAG_LEN_AT..BODY_AT], b"\x06v0.5.0");
    // The algorithm id is the one the key file uses.
    assert_eq!(s[4], keyfile::encode_verifying_key(&vk)[5]);
    // The body is a plain ML-DSA-87 signature of the documented message.
    let body = Signature::from_bytes(MlDsa87, &s[BODY_AT..]).unwrap();
    assert_eq!(
        sig::verify(&vk, &message(TAG, FILE), b"latticeshield-v2-release", &body),
        Ok(())
    );
    assert_eq!(relsig::verify(&vk, TAG, FILE, &s), Ok(()));

    let longest = "Az09._+-".repeat(8);
    for tag in ["v", &longest] {
        let s = relsig::sign(&sk, tag, FILE, &mut OsRng).unwrap();
        assert_eq!(s.len(), 54 + tag.len() + 4627);
        assert_eq!(relsig::verify(&vk, tag, FILE, &s), Ok(()));
    }
}

#[test]
fn the_exact_bytes_are_signed() {
    let (_, vk, s) = signed();
    let extended = [FILE, b"\n"].concat();
    let unix: Vec<u8> = FILE.iter().copied().filter(|b| *b != b'\r').collect();
    for other in [&FILE[..FILE.len() - 1], &extended, &unix, b""] {
        assert_eq!(
            relsig::verify(&vk, TAG, other, &s),
            Err(ReleaseSigError::Invalid)
        );
    }
}

#[test]
fn an_invalid_tag_is_refused_to_sign_and_to_verify() {
    let (sk, vk, s) = signed();
    let long = "a".repeat(65);
    for tag in [
        "", &long, "v1 ", "v1\n", "v1/2", "vé", "v1\0", "v:1", "-v1", "--force",
    ] {
        assert_eq!(
            relsig::sign(&sk, tag, FILE, &mut OsRng),
            Err(ReleaseSigError::InvalidTag),
            "{tag:?}"
        );
        assert_eq!(
            relsig::verify(&vk, tag, FILE, &s),
            Err(ReleaseSigError::InvalidTag),
            "{tag:?}"
        );
    }
}

#[test]
fn a_signature_for_another_tag_never_verifies() {
    let (sk, vk, s) = signed();
    for expected in ["v0.6.0", "v0.5.00", "v0.5.", "V0.5.0"] {
        assert_eq!(
            relsig::verify(&vk, expected, FILE, &s),
            Err(ReleaseSigError::WrongTag {
                signed: TAG.into(),
                expected: expected.into()
            })
        );
        // The stored tag edited to the expected one: the signature covers the tag.
        let edited = [&s[..TAG_LEN_AT], &message(expected, b""), &s[BODY_AT..]].concat();
        assert_eq!(
            relsig::verify(&vk, expected, FILE, &edited),
            Err(ReleaseSigError::Invalid),
            "{expected}"
        );
    }
    // Bytes cannot move between the tag and the file.
    let s = relsig::sign(&sk, "v1", b"0 file", &mut OsRng).unwrap();
    let moved = [&s[..TAG_LEN_AT], b"\x03v10", &s[56..]].concat();
    assert_eq!(
        relsig::verify(&vk, "v10", b" file", &moved),
        Err(ReleaseSigError::Invalid)
    );
}

#[test]
fn a_stored_tag_that_is_not_a_tag_is_malformed() {
    let (_, vk, s) = signed();
    let long = "a".repeat(65);
    for stored in ["", &long, "v1\x1b[2J", "v1 ", "-v1"] {
        let bad = [&s[..TAG_LEN_AT], &message(stored, b""), &s[BODY_AT..]].concat();
        assert_eq!(
            relsig::verify(&vk, TAG, FILE, &bad),
            Err(ReleaseSigError::MalformedTag),
            "{stored:?}"
        );
    }
}

#[test]
fn every_wrong_length_is_refused() {
    let (_, vk, s) = signed();
    let extended = [&s[..], &[0]].concat();
    let doubled = s.repeat(2);
    for bad in (0..s.len())
        .map(|n| &s[..n])
        .chain([&extended[..], &doubled])
    {
        // Also at 4680 bytes, the length of an untagged file of the earlier layout.
        let error = if bad.len() <= TAG_LEN_AT {
            ReleaseSigError::Truncated
        } else {
            ReleaseSigError::WrongLength {
                expected: s.len(),
                actual: bad.len(),
            }
        };
        assert_eq!(relsig::verify(&vk, TAG, FILE, bad), Err(error));
    }
    // The length follows the stored tag length.
    let mut bad = s.clone();
    bad[TAG_LEN_AT] = 7;
    assert_eq!(
        relsig::verify(&vk, TAG, FILE, &bad),
        Err(ReleaseSigError::WrongLength {
            expected: s.len() + 1,
            actual: s.len()
        })
    );
}

/// A tagged file cut to the 4,680 bytes of the earlier layout is malformed for every tag
/// length, never "the earlier format".
#[test]
fn a_tagged_file_of_any_tag_length_cut_to_4680_bytes_is_malformed() {
    let (sk, vk) = sig::generate(MlDsa87, &mut OsRng);
    for len in 1..=64 {
        let tag = "v".repeat(len);
        let whole = relsig::sign(&sk, &tag, FILE, &mut OsRng).unwrap();
        assert_eq!(whole.len(), 4681 + len);
        assert_eq!(
            relsig::verify(&vk, &tag, FILE, &whole[..4680]),
            Err(ReleaseSigError::WrongLength {
                expected: 4681 + len,
                actual: 4680
            }),
            "tag of {len} characters"
        );
    }
}

#[test]
fn a_file_of_the_earlier_layout_is_reported_as_untagged() {
    let (_, vk, s) = signed();
    // No tag length and no tag: the signature follows the key id.
    let mut untagged = [&s[..TAG_LEN_AT], &s[BODY_AT..]].concat();
    // The first signature byte is random; as 0 it never reads as a tag length.
    untagged[TAG_LEN_AT] = 0;
    assert_eq!(untagged.len(), 4680);
    assert_eq!(
        relsig::verify(&vk, TAG, FILE, &untagged),
        Err(ReleaseSigError::Untagged)
    );
}

#[test]
fn wrong_magic_is_refused() {
    let (_, vk, s) = signed();
    for i in 0..4 {
        let mut bad = s.clone();
        bad[i] ^= 1;
        assert_eq!(
            relsig::verify(&vk, TAG, FILE, &bad),
            Err(ReleaseSigError::BadMagic)
        );
    }
    // A key file given as the signature is not "a file of the wrong length".
    assert_eq!(
        relsig::verify(&vk, TAG, FILE, &keyfile::encode_verifying_key(&vk)),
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
            relsig::verify(&vk, TAG, FILE, &bad),
            Err(ReleaseSigError::UnsupportedAlgorithm(id))
        );
    }
}

/// A real ML-DSA-65 signature of the right message, in a file under its own id.
#[test]
fn an_ml_dsa_65_release_signature_is_refused() {
    let (_, vk87, _) = signed();
    let (sk65, vk65) = sig::generate(MlDsa65, &mut OsRng);
    let body = sig::sign(&sk65, &message(TAG, FILE), RELEASE_CONTEXT, &mut OsRng).unwrap();
    let fingerprint = keyfile::fingerprint(&vk65);
    let key_id: Vec<u8> = (0..96)
        .step_by(2)
        .map(|i| u8::from_str_radix(&fingerprint[i..i + 2], 16).unwrap())
        .collect();
    let file = [
        b"LSS1\x01",
        &key_id[..],
        &message(TAG, b""),
        body.as_bytes(),
    ]
    .concat();
    assert_eq!(
        relsig::verify(&vk87, TAG, FILE, &file),
        Err(ReleaseSigError::UnsupportedAlgorithm(0x01))
    );
    assert_eq!(
        relsig::verify(&vk65, TAG, FILE, &file),
        Err(ReleaseSigError::UnsupportedKey(MlDsa65))
    );
    assert_eq!(
        relsig::sign(&sk65, TAG, FILE, &mut OsRng),
        Err(ReleaseSigError::UnsupportedKey(MlDsa65))
    );
}

#[test]
fn a_signature_by_another_key_is_reported_as_such() {
    let (_, vk, s) = signed();
    let (other_sk, other) = sig::generate(MlDsa87, &mut OsRng);
    let wrong = ReleaseSigError::WrongKey {
        signer: keyfile::fingerprint(&vk),
        given: keyfile::fingerprint(&other),
    };
    assert_eq!(relsig::verify(&other, TAG, FILE, &s), Err(wrong.clone()));
    // Compared before the tag and the signature.
    assert_eq!(
        relsig::verify(&other, "v0.6.0", b"tampered", &s),
        Err(wrong)
    );
    // Renaming the signer to the given key does not make it that key's signature.
    let mut forged = relsig::sign(&other_sk, TAG, FILE, &mut OsRng).unwrap();
    forged[5..TAG_LEN_AT].copy_from_slice(&s[5..TAG_LEN_AT]);
    assert_eq!(
        relsig::verify(&vk, TAG, FILE, &forged),
        Err(ReleaseSigError::Invalid)
    );
}

#[test]
fn a_signature_of_another_role_in_a_release_file_is_refused() {
    let (sk, vk, s) = signed();
    let in_release_file = |ctx: &[u8]| {
        let body = sig::sign(&sk, &message(TAG, FILE), ctx, &mut OsRng).unwrap();
        relsig::verify(&vk, TAG, FILE, &[&s[..BODY_AT], body.as_bytes()].concat())
    };
    for ctx in [
        SERVER_HELLO_CONTEXT,
        CLIENT_AUTH_CONTEXT,
        CLOUD_COMMAND_CONTEXT,
        BRIDGE_HEARTBEAT_CONTEXT,
        BRIDGE_REGISTER_CONTEXT,
        CLOUD_REGISTER_CONTEXT,
        b"",
    ] {
        assert_eq!(
            in_release_file(ctx),
            Err(ReleaseSigError::Invalid),
            "{ctx:?}"
        );
    }
    // Control: only the context makes the difference.
    assert_eq!(in_release_file(RELEASE_CONTEXT), Ok(()));
}
