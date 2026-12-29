//! SLH-DSA key files (`LSA1`).

mod common;

use std::path::Path;

use common::{ml_key, slh_key, Scratch, OPENSSL_LOG};
use latticeshield_audit::keys::*;
use latticeshield_crypto::keyfile::{self, KeyKind};
use latticeshield_crypto::sig;
use latticeshield_crypto::suite::SignatureAlgorithm;
use rand_core::OsRng;

fn sk_error(bytes: &[u8]) -> KeyFormatError {
    decode_signing_key(bytes).err().expect("key accepted")
}

#[test]
fn layout_and_fingerprint_match_the_ones_computed_with_openssl() {
    let vk = slh_key().verifying_key();
    let (sk_file, vk_file) = (encode_signing_key(slh_key()), encode_verifying_key(&vk));
    assert_eq!(sk_file.len(), 6 + 128);
    assert_eq!(sk_file[..6], *b"LSA1\x01\x01");
    let seeds = [[0x51; 32], [0x52; 32], [0x53; 32]].concat();
    assert_eq!(sk_file[6..102], seeds, "SK.seed | SK.prf | PK.seed");
    assert_eq!(vk_file.len(), 6 + 64);
    assert_eq!(vk_file[..6], *b"LSA1\x02\x01");
    assert_eq!(vk_file[6..], sk_file[70..], "PK.seed | PK.root");
    // The genesis line of the OpenSSL log holds the fingerprint of the key OpenSSL
    // generated from the same seeds.
    let log = std::str::from_utf8(OPENSSL_LOG).unwrap();
    let genesis = log.lines().next().unwrap();
    assert!(genesis.contains(&format!("\"slh_dsa_key\":\"{}\"", fingerprint(&vk))));
    assert_eq!(fingerprint(&vk).len(), 96);
    assert_eq!(decode_verifying_key(&vk_file).unwrap(), vk);
    let back = decode_signing_key(&sk_file).unwrap();
    assert_eq!(*encode_signing_key(&back), *sk_file);
}

#[test]
fn malformed_key_files_are_refused() {
    let sk = encode_signing_key(slh_key());
    let vk = encode_verifying_key(&slh_key().verifying_key());
    let with = |file: &[u8], at: usize, byte: u8| {
        let mut f = file.to_vec();
        f[at] = byte;
        f
    };
    use KeyFormatError as E;
    for (good, body) in [(&sk[..], 128), (&vk[..], 64)] {
        let error = |bytes: &[u8]| {
            if body == 128 {
                sk_error(bytes)
            } else {
                decode_verifying_key(bytes).unwrap_err()
            }
        };
        assert_eq!(error(&[]), E::Truncated);
        assert_eq!(error(&good[..5]), E::Truncated);
        assert_eq!(error(&with(good, 0, b'X')), E::BadMagic);
        assert_eq!(error(&with(good, 4, 3)), E::UnknownKind(3));
        assert_eq!(error(&with(good, 5, 2)), E::UnknownAlgorithm(2));
        let (expected, long) = (body, [good, &[0]].concat());
        for (bytes, actual) in [(&good[..good.len() - 1], body - 1), (&long[..], body + 1)] {
            assert_eq!(error(bytes), E::WrongLength { expected, actual });
        }
    }
    let (signing, verifying) = (KeyKind::Signing, KeyKind::Verifying);
    let wrong = |expected, found| E::WrongKind { expected, found };
    assert_eq!(sk_error(&vk), wrong(signing, verifying));
    assert_eq!(
        decode_verifying_key(&sk).unwrap_err(),
        wrong(verifying, signing)
    );
    // A key file of the other algorithm.
    let ml = keyfile::encode_verifying_key(&ml_key().verifying_key());
    assert_eq!(decode_verifying_key(&ml).unwrap_err(), E::BadMagic);
    // PK.root that does not belong to the seeds.
    assert_eq!(sk_error(&with(&sk, 133, !sk[133])), E::KeyPairMismatch);
}

#[test]
fn only_ml_dsa_87_is_accepted_as_the_second_key() {
    let (ml65, vk65) = sig::generate(SignatureAlgorithm::MlDsa65, &mut OsRng);
    let refused = Some(NotMlDsa87(SignatureAlgorithm::MlDsa65));
    let slh = || decode_signing_key(&encode_signing_key(slh_key())).unwrap();
    assert_eq!(SigningKeys::new(slh(), ml65).err(), refused);
    assert_eq!(
        VerifyingKeys::new(slh().verifying_key(), vk65).err(),
        refused
    );
    let keys = SigningKeys::new(slh(), ml_key()).unwrap();
    let expected = VerifyingKeys::new(slh().verifying_key(), ml_key().verifying_key()).unwrap();
    assert_eq!(*keys.verifying_keys(), expected);
}

#[cfg(unix)]
#[test]
fn key_files_on_disk_have_the_permission_rule_of_signing_keys() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let d = Scratch::new();
    let (sp, vp) = (d.path("audit.sk"), d.path("audit.vk"));
    let vk = slh_key().verifying_key();
    save_signing_key(&sp, slh_key()).unwrap();
    save_verifying_key(&vp, &vk).unwrap();
    // A second save replaces the file.
    save_signing_key(&sp, slh_key()).unwrap();
    assert_eq!(d.entries(), ["audit.sk", "audit.vk"], "no temporary file");
    assert_eq!(mode(&sp), 0o600);
    assert_eq!(std::fs::read(&sp).unwrap(), *encode_signing_key(slh_key()));
    assert_eq!(load_verifying_key(&vp).unwrap(), vk);
    assert_eq!(load_signing_key(&sp).unwrap().verifying_key(), vk);
    for m in [0o640, 0o620, 0o604, 0o602] {
        std::fs::set_permissions(&sp, std::fs::Permissions::from_mode(m)).unwrap();
        let e = load_signing_key(&sp).err().expect("insecure key loaded");
        assert!(
            matches!(&e, KeyIoError::InsecurePermissions { path, mode } if *path == sp && *mode == m),
            "{e:?}"
        );
    }
    std::fs::set_permissions(&sp, std::fs::Permissions::from_mode(0o400)).unwrap();
    assert!(load_signing_key(&sp).is_ok());
}

#[test]
fn unreadable_paths_and_wrong_files_name_the_path() {
    let d = Scratch::new();
    let missing = d.path("missing.vk");
    let e = load_verifying_key(&missing).unwrap_err();
    assert!(
        matches!(&e, KeyIoError::Io { path, reason }
            if *path == missing && reason.kind() == std::io::ErrorKind::NotFound),
        "{e:?}"
    );
    let e = load_verifying_key(&d.0).unwrap_err();
    assert!(e.to_string().ends_with("not a regular file"), "{e}");
    let long = d.path("long.vk");
    std::fs::write(&long, vec![0u8; 1 << 16]).unwrap();
    let e = load_verifying_key(&long).unwrap_err();
    assert!(
        matches!(&e, KeyIoError::Format { path, reason: KeyFormatError::BadMagic } if *path == long),
        "{e:?}"
    );
}

#[test]
fn a_wrong_length_is_the_length_of_the_file() {
    let d = Scratch::new();
    let vk = encode_verifying_key(&slh_key().verifying_key());
    let sk = encode_signing_key(slh_key());
    // 5 bytes too long, and much longer than what is read.
    for extra in [5, 5000] {
        let (sp, vp) = (d.path("long.sk"), d.path("long.vk"));
        for (path, file) in [(&sp, &sk[..]), (&vp, &vk[..])] {
            save_signing_key(path, slh_key()).unwrap(); // for the mode
            std::fs::write(path, [file, &vec![0; extra]].concat()).unwrap();
        }
        let e = load_signing_key(&sp).err().unwrap().to_string();
        let expected = format!("key file body is {} bytes, expected 128", 128 + extra);
        assert!(e.ends_with(&expected), "{e}");
        let e = load_verifying_key(&vp).unwrap_err().to_string();
        let expected = format!("key file body is {} bytes, expected 64", 64 + extra);
        assert!(e.ends_with(&expected), "{e}");
    }
}

/// What a killed process with the same id leaves must not block a save.
#[test]
fn a_stale_temporary_file_does_not_block_a_save() {
    let d = Scratch::new();
    let stale = format!(".audit.vk.tmp-{}", std::process::id());
    std::fs::write(d.path(&stale), b"stale").unwrap();
    save_verifying_key(&d.path("audit.vk"), &slh_key().verifying_key()).unwrap();
    assert_eq!(d.entries(), [stale.as_str(), "audit.vk"]);
    assert_eq!(std::fs::read(d.path(&stale)).unwrap(), b"stale");
}

#[cfg(unix)]
#[test]
fn a_key_saved_over_a_symlink_replaces_the_link_and_not_its_target() {
    let d = Scratch::new();
    let (target, link) = (d.path("target"), d.path("audit.sk"));
    std::fs::write(&target, b"untouched").unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();
    save_signing_key(&link, slh_key()).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
    let meta = std::fs::symlink_metadata(&link).unwrap();
    assert!(meta.file_type().is_file());
    assert!(load_signing_key(&link).is_ok());
}
