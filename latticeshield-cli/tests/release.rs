//! `keygen release`, `release sign` and `release verify` through the real binary.

use assert_cmd::Command;
use latticeshield_crypto::keyfile;
use latticeshield_crypto::suite::SignatureAlgorithm;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tempfile::{tempdir, TempDir};

/// A hung CLI is killed.
const TEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
const CHECKSUMS: &[u8] = b"aa11  bin-linux \r\nbb22  mac\n";
const TAG: &str = "v0.5.0";
/// Header up to and with the tag, then the signature.
const BODY_AT: usize = 54 + TAG.len();
const SIGNATURE_LEN: usize = BODY_AT + 4627;
const LIMIT: usize = 16 * 1024 * 1024;

/// Exit code, stdout and stderr of the CLI run in `dir`.
fn run(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_latticeshield"))
        .args(args)
        .current_dir(dir)
        .timeout(TEST_TIMEOUT)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

/// Name, mode and content of everything under `dir`, sorted by name.
fn snapshot(dir: &Path) -> Vec<(PathBuf, u32, Vec<u8>)> {
    let mut files = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        let meta = std::fs::metadata(&path).unwrap();
        let content = if meta.is_dir() {
            files.extend(snapshot(&path));
            Vec::new()
        } else {
            std::fs::read(&path).unwrap()
        };
        files.push((path, meta.permissions().mode() & 0o777, content));
    }
    files.sort();
    files
}

/// Requires exit 1, nothing on stdout, exactly `Error: <message>` on stderr and
/// `dir` unchanged.
#[track_caller]
fn refused(dir: &Path, args: &[&str], message: &str) {
    let before = snapshot(dir);
    let (code, stdout, stderr) = run(dir, args);
    assert_eq!(stderr, format!("Error: {message}\n"), "{args:?}");
    assert_eq!((code, stdout.as_str()), (1, ""), "{args:?}");
    assert!(snapshot(dir) == before, "{args:?}: files changed");
}

fn fp(dir: &Path, vk: &str) -> String {
    keyfile::fingerprint(&keyfile::load_verifying_key(&dir.join(vk)).unwrap())
}

const SIGN: [&str; 7] = [
    "release",
    "sign",
    "--sk",
    "release.sk",
    "checksums.txt",
    "--tag",
    TAG,
];
const VERIFY: [&str; 7] = [
    "release",
    "verify",
    "--vk",
    "release.vk",
    "checksums.txt",
    "--tag",
    TAG,
];

/// A directory with a release key pair and `checksums.txt`.
fn with_key() -> TempDir {
    let d = tempdir().unwrap();
    let (code, _, stderr) = run(d.path(), &["keygen", "release", "."]);
    assert_eq!(code, 0, "{stderr}");
    std::fs::write(d.path().join("checksums.txt"), CHECKSUMS).unwrap();
    d
}

/// The same with `checksums.txt.sig`.
fn with_signature() -> TempDir {
    let d = with_key();
    let (code, _, stderr) = run(d.path(), &SIGN);
    assert_eq!(code, 0, "{stderr}");
    d
}

const TAMPERED: &str =
    "checksums.txt: signature verification failed: the file or its signature was altered";

#[test]
fn keygen_release_writes_an_ml_dsa_87_pair() {
    let d = tempdir().unwrap();
    let (code, stdout, stderr) = run(d.path(), &["keygen", "release", "keys"]);
    assert_eq!((code, stderr.as_str()), (0, ""));
    let keys = d.path().join("keys");
    let files = snapshot(&keys);
    let names: Vec<_> = files.iter().map(|(p, m, _)| (p.clone(), *m)).collect();
    assert_eq!(
        names,
        [
            (keys.join("release.sk"), 0o600),
            (keys.join("release.vk"), 0o644)
        ]
    );
    let sk = keyfile::load_signing_key(&keys.join("release.sk")).unwrap();
    let vk = keyfile::load_verifying_key(&keys.join("release.vk")).unwrap();
    assert_eq!(sk.algorithm(), SignatureAlgorithm::MlDsa87);
    assert_eq!(sk.verifying_key(), vk);
    assert_eq!(
        stdout,
        format!(
            "Release key pair generated:\n  Signing key:    keys/release.sk (0600, keep it offline)\n  Verifying key:  keys/release.vk (0644, publish it)\n  Algorithm:      ML-DSA-87\n  Fingerprint:    SHA-384:{}\n",
            keyfile::fingerprint(&vk)
        )
    );
}

#[test]
fn keygen_release_into_an_unusable_directory_is_one_clear_line() {
    let d = tempdir().unwrap();
    std::fs::write(d.path().join("file"), b"x").unwrap();
    refused(
        d.path(),
        &["keygen", "release", "file/keys"],
        "creating directory file/keys: Not a directory (os error 20)",
    );
}

#[test]
fn keygen_release_has_no_algorithm_choice() {
    let d = tempdir().unwrap();
    let args = ["keygen", "release", "k", "--algorithm", "ml-dsa-65"];
    let (code, stdout, stderr) = run(d.path(), &args);
    assert_eq!((code, stdout.as_str()), (2, ""));
    assert!(
        stderr.contains("unexpected argument '--algorithm'"),
        "{stderr}"
    );
    assert!(!d.path().join("k").exists());
}

/// Signs, then verifies in a directory holding only what a user downloads.
#[test]
fn round_trip_with_only_the_public_files() {
    let d = with_key();
    let before = snapshot(d.path());
    let id = fp(d.path(), "release.vk");
    let (code, stdout, stderr) = run(d.path(), &SIGN);
    assert_eq!((code, stderr.as_str()), (0, ""));
    assert_eq!(
        stdout,
        format!(
            "Signed:      checksums.txt\nSignature:   checksums.txt.sig\nRelease:     v0.5.0\nFingerprint: SHA-384:{id}\n"
        )
    );
    let sig_path = d.path().join("checksums.txt.sig");
    assert_eq!(std::fs::read(&sig_path).unwrap().len(), SIGNATURE_LEN);
    let after = snapshot(d.path());
    assert_eq!(after.len(), 4);
    assert!(before.iter().all(|f| after.contains(f)), "a file changed");

    let user = tempdir().unwrap();
    for name in ["release.vk", "checksums.txt", "checksums.txt.sig"] {
        std::fs::copy(d.path().join(name), user.path().join(name)).unwrap();
    }
    let good = |sig: &str| {
        format!(
            "Valid release signature\nFile:        checksums.txt\nSignature:   {sig}\nRelease:     v0.5.0\nFingerprint: SHA-384:{id}\n"
        )
    };
    assert_eq!(
        run(user.path(), &VERIFY),
        (0, good("checksums.txt.sig"), String::new())
    );
    std::fs::rename(
        user.path().join("checksums.txt.sig"),
        user.path().join("other"),
    )
    .unwrap();
    let explicit = [&VERIFY[..], &["--sig", "other"]].concat();
    assert_eq!(
        run(user.path(), &explicit),
        (0, good("other"), String::new())
    );
    refused(
        user.path(),
        &VERIFY,
        "checksums.txt.sig: No such file or directory (os error 2)",
    );
}

#[test]
fn a_flip_in_any_file_byte_or_a_changed_length_is_refused() {
    let d = with_signature();
    let path = d.path().join("checksums.txt");
    let mut variants: Vec<Vec<u8>> = (0..CHECKSUMS.len())
        .map(|i| {
            let mut v = CHECKSUMS.to_vec();
            v[i] ^= 1 << (i % 8);
            v
        })
        .collect();
    variants.push(CHECKSUMS[..CHECKSUMS.len() - 1].to_vec());
    variants.push([CHECKSUMS, b"\n"].concat());
    for v in variants {
        std::fs::write(&path, v).unwrap();
        refused(d.path(), &VERIFY, TAMPERED);
    }
    // Control: the original content still verifies.
    std::fs::write(&path, CHECKSUMS).unwrap();
    assert_eq!(run(d.path(), &VERIFY).0, 0);
}

#[test]
fn a_flip_in_a_signature_byte_is_refused() {
    let d = with_signature();
    let path = d.path().join("checksums.txt.sig");
    let original = std::fs::read(&path).unwrap();
    for i in (BODY_AT..SIGNATURE_LEN)
        .step_by(211)
        .chain([SIGNATURE_LEN - 1])
    {
        let mut v = original.clone();
        v[i] ^= 1 << (i % 8);
        std::fs::write(&path, v).unwrap();
        refused(d.path(), &VERIFY, TAMPERED);
    }
}

#[test]
fn a_malformed_signature_file_is_refused() {
    let d = with_signature();
    let path = d.path().join("checksums.txt.sig");
    let original = std::fs::read(&path).unwrap();
    let extended = [&original[..], b"\n"].concat();
    let doubled = original.repeat(2);
    for v in [
        &original[..54],
        &original[..BODY_AT],
        // The length of a file of the earlier, untagged layout.
        &original[..4680],
        &original[..SIGNATURE_LEN - 1],
        &extended,
        &doubled,
    ] {
        std::fs::write(&path, v).unwrap();
        refused(
            d.path(),
            &VERIFY,
            &format!(
                "checksums.txt.sig: malformed release signature file: {} bytes, expected {SIGNATURE_LEN}",
                v.len()
            ),
        );
    }
    for n in [0, 4, 53] {
        std::fs::write(&path, &original[..n]).unwrap();
        refused(
            d.path(),
            &VERIFY,
            "checksums.txt.sig: malformed release signature file: shorter than its header",
        );
    }
    // The layout before the tag was added: no tag length and no tag.
    let mut untagged = [&original[..53], &original[BODY_AT..]].concat();
    // Signature bytes that happen to read as a tag length and a tag would look like a
    // cut tagged file.
    untagged[53] = 0;
    assert_eq!(untagged.len(), 4680);
    std::fs::write(&path, untagged).unwrap();
    refused(
        d.path(),
        &VERIFY,
        "checksums.txt.sig: this is the earlier release signature format, without a tag: sign the file again with --tag",
    );
    let mut bad_tag = original.clone();
    bad_tag[54] = 0x1b;
    std::fs::write(&path, bad_tag).unwrap();
    refused(
        d.path(),
        &VERIFY,
        "checksums.txt.sig: malformed release signature file: it holds an invalid release tag",
    );
    std::fs::write(&path, [b"LSK2", &original[4..]].concat()).unwrap();
    refused(
        d.path(),
        &VERIFY,
        "checksums.txt.sig: malformed release signature file: it does not start with LSS1",
    );
    for (id, name) in [(0x01, "0x01 (ML-DSA-65)"), (0x7f, "0x7f")] {
        let mut v = original.clone();
        v[4] = id;
        std::fs::write(&path, v).unwrap();
        refused(
            d.path(),
            &VERIFY,
            &format!("checksums.txt.sig: unsupported signature algorithm {name}: releases are signed with ML-DSA-87"),
        );
    }
}

#[test]
fn a_signature_by_another_key_names_both_keys() {
    let d = with_signature();
    let other = with_key();
    std::fs::copy(other.path().join("release.vk"), d.path().join("other.vk")).unwrap();
    let message = format!(
        "checksums.txt.sig: signed by another key: the signature names SHA-384:{}, the given verifying key is SHA-384:{}",
        fp(d.path(), "release.vk"),
        fp(d.path(), "other.vk")
    );
    let args = [
        "release",
        "verify",
        "--vk",
        "other.vk",
        "checksums.txt",
        "--tag",
        TAG,
    ];
    refused(d.path(), &args, &message);
    // Not reported as a tampered file even when the file changed too.
    std::fs::write(d.path().join("checksums.txt"), b"changed").unwrap();
    refused(d.path(), &args, &message);
}

/// An old checksums file with its old valid signature is not a new release.
#[test]
fn a_signature_for_another_release_is_refused() {
    let d = with_signature();
    let next = [&VERIFY[..6], &["v0.6.0"]].concat();
    refused(
        d.path(),
        &next,
        "checksums.txt.sig: signed for release v0.5.0, expected v0.6.0",
    );
    let path = d.path().join("checksums.txt.sig");
    let mut edited = std::fs::read(&path).unwrap();
    edited[54..BODY_AT].copy_from_slice(b"v0.6.0");
    std::fs::write(&path, edited).unwrap();
    refused(d.path(), &next, TAMPERED);
}

#[test]
fn the_tag_is_required_and_checked() {
    let d = with_key();
    let before = snapshot(d.path());
    for args in [&SIGN[..5], &VERIFY[..5]] {
        let (code, stdout, stderr) = run(d.path(), args);
        assert_eq!((code, stdout.as_str()), (2, ""));
        assert!(stderr.contains("--tag <TAG>"), "{stderr}");
    }
    assert!(snapshot(d.path()) == before);

    let d = with_signature();
    let long = "a".repeat(65);
    for tag in ["", "v1 ", "v1/2", "vé", "-v1", "--force", &long] {
        let tag = format!("--tag={tag}");
        for args in [
            [&SIGN[..5], &[&tag, "--out", "new.sig"]].concat(),
            [&VERIFY[..5], &[&tag]].concat(),
        ] {
            refused(
                d.path(),
                &args,
                "--tag: a release tag is 1 to 64 characters of A-Z, a-z, 0-9 and . _ + -, and does not start with -",
            );
        }
    }
}

#[test]
fn an_ml_dsa_65_key_is_refused() {
    let d = with_signature();
    latticeshield_bridge::identity::save_key_pair(d.path(), "small", SignatureAlgorithm::MlDsa65)
        .unwrap();
    let why = "this is an ML-DSA-65 key: releases are signed with ML-DSA-87";
    refused(
        d.path(),
        &[
            "release",
            "sign",
            "--sk",
            "small.sk",
            "checksums.txt",
            "--out",
            "new.sig",
            "--tag",
            TAG,
        ],
        &format!("small.sk: {why}"),
    );
    refused(
        d.path(),
        &[
            "release",
            "verify",
            "--vk",
            "small.vk",
            "checksums.txt",
            "--tag",
            TAG,
        ],
        &format!("small.vk: {why}"),
    );
}

#[test]
fn unusable_key_files_are_refused() {
    let d = with_key();
    std::fs::write(d.path().join("raw"), b"not a key file").unwrap();
    let sign = |sk| ["release", "sign", "--sk", sk, "checksums.txt", "--tag", TAG];
    refused(
        d.path(),
        &sign("release.vk"),
        "release.vk: expected a Signing key file, found a Verifying key file; give the signing key (.sk), not the verifying key (.vk)",
    );
    refused(
        d.path(),
        &sign("missing"),
        "missing: No such file or directory (os error 2)",
    );
    refused(
        d.path(),
        &[
            "release",
            "verify",
            "--vk",
            "raw",
            "checksums.txt",
            "--tag",
            TAG,
        ],
        "raw: not a LatticeShield v2 key file (missing header); regenerate the key",
    );
    let sk = d.path().join("release.sk");
    std::fs::set_permissions(&sk, std::fs::Permissions::from_mode(0o640)).unwrap();
    refused(
        d.path(),
        &SIGN,
        "release.sk: signing key file has mode 640, readable or writable by group or others; run chmod 600",
    );
}

#[test]
fn files_up_to_16_mib_are_signed_and_larger_ones_refused() {
    let d = with_key();
    let path = d.path().join("checksums.txt");
    std::fs::write(&path, vec![0x61; LIMIT]).unwrap();
    let (code, _, stderr) = run(d.path(), &SIGN);
    assert_eq!(code, 0, "{stderr}");
    let (code, _, stderr) = run(d.path(), &VERIFY);
    assert_eq!(code, 0, "{stderr}");

    std::fs::write(&path, vec![0x61; LIMIT + 1]).unwrap();
    let message = "checksums.txt: larger than the 16 MiB limit";
    refused(d.path(), &[&SIGN[..], &["--force"]].concat(), message);
    refused(d.path(), &VERIFY, message);
}

#[test]
fn sign_refuses_to_overwrite_without_force() {
    let d = with_signature();
    refused(
        d.path(),
        &SIGN,
        "refusing to overwrite checksums.txt.sig; nothing was written (use --force to overwrite)",
    );
    let custom = [&SIGN[..], &["--out", "custom"]].concat();
    std::fs::write(d.path().join("custom"), b"mine").unwrap();
    refused(
        d.path(),
        &custom,
        "refusing to overwrite custom; nothing was written (use --force to overwrite)",
    );
    let old = std::fs::read(d.path().join("checksums.txt.sig")).unwrap();
    let (code, stdout, stderr) = run(d.path(), &[&custom[..], &["--force"]].concat());
    assert_eq!((code, stderr.as_str()), (0, ""));
    assert!(stdout.contains("Signature:   custom\n"), "{stdout}");
    assert_eq!(
        std::fs::read(d.path().join("custom")).unwrap().len(),
        SIGNATURE_LEN
    );
    assert!(old == std::fs::read(d.path().join("checksums.txt.sig")).unwrap());
    let verify = [&VERIFY[..], &["--sig", "custom"]].concat();
    assert_eq!(run(d.path(), &verify).0, 0);
}

/// `--force` replaces an old signature, never the signing key or the signed file.
#[test]
fn force_never_overwrites_the_inputs() {
    let d = with_key();
    std::os::unix::fs::symlink("release.sk", d.path().join("link")).unwrap();
    for (input, link) in [("release.sk", "hard-sk"), ("checksums.txt", "hard-file")] {
        std::fs::hard_link(d.path().join(input), d.path().join(link)).unwrap();
    }
    for (out, input) in [
        ("release.sk", "release.sk"),
        ("./release.sk", "release.sk"),
        ("link", "release.sk"),
        ("checksums.txt", "checksums.txt"),
        ("hard-sk", "release.sk"),
        ("hard-file", "checksums.txt"),
    ] {
        refused(
            d.path(),
            &[&SIGN[..], &["--force", "--out", out]].concat(),
            &format!("--out {out} is the input {input}; nothing was written"),
        );
    }
}

#[test]
fn force_never_overwrites_a_key_file() {
    let d = with_key();
    for (key, copy) in [("release.sk", "other.sk"), ("release.vk", "other.vk")] {
        std::fs::copy(d.path().join(key), d.path().join(copy)).unwrap();
        refused(
            d.path(),
            &[&SIGN[..], &["--force", "--out", copy]].concat(),
            &format!(
                "refusing to overwrite {copy}: it is a LatticeShield key file; nothing was written"
            ),
        );
    }
}

#[test]
fn force_never_overwrites_an_audit_key_file() {
    let d = with_key();
    assert_eq!(run(d.path(), &["keygen", "audit", "."]).0, 0);
    for key in ["audit-slh.sk", "audit-slh.vk"] {
        refused(
            d.path(),
            &[&SIGN[..], &["--force", "--out", key]].concat(),
            &format!(
                "refusing to overwrite {key}: it is a LatticeShield key file; nothing was written"
            ),
        );
    }
}

/// Only a link that leads nowhere is reported as one: other failures keep their cause.
#[test]
fn a_symlink_that_cannot_be_resolved_is_reported_with_the_cause() {
    let d = with_key();
    std::os::unix::fs::symlink("loop", d.path().join("loop")).unwrap();
    let cause = d.path().join("loop").canonicalize().unwrap_err();
    assert_ne!(cause.kind(), std::io::ErrorKind::NotFound);
    let args = [&SIGN[..], &["--force", "--out", "loop"]].concat();
    let (code, stdout, stderr) = run(d.path(), &args);
    assert_eq!(
        stderr,
        format!("Error: refusing to overwrite loop: {cause}; nothing was written\n")
    );
    assert_eq!((code, stdout.as_str()), (1, ""));
    assert_eq!(
        std::fs::read_link(d.path().join("loop")).unwrap(),
        Path::new("loop")
    );
    assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 4);
}

/// `--force` puts a new file in place: it never writes into the old one, so a write
/// that fails half way cannot damage it.
#[test]
fn force_replaces_the_old_signature_instead_of_writing_into_it() {
    let d = with_signature();
    let (sig, link) = (d.path().join("checksums.txt.sig"), d.path().join("link"));
    std::fs::hard_link(&sig, &link).unwrap();
    let old = std::fs::read(&sig).unwrap();
    assert_eq!(run(d.path(), &[&SIGN[..], &["--force"]].concat()).0, 0);
    assert!(std::fs::read(&link).unwrap() == old, "written in place");
    assert!(std::fs::read(&sig).unwrap() != old, "not replaced");
    assert_eq!(snapshot(d.path()).len(), 5, "a temporary file was left");
}

/// Whether a file can be created in `dir` although its mode forbids it (root).
fn still_writable(dir: &Path) -> bool {
    let probe = dir.join("probe");
    std::fs::write(&probe, b"").is_ok_and(|()| std::fs::remove_file(&probe).is_ok())
}

/// A symlink given as `--out` stays a link: the file it points to is replaced.
#[test]
fn force_writes_through_a_symlink() {
    let d = with_signature();
    let store = d.path().join("store");
    std::fs::create_dir(&store).unwrap();
    let (link, target) = (d.path().join("checksums.txt.sig"), store.join("real.sig"));
    std::fs::rename(&link, &target).unwrap();
    std::os::unix::fs::symlink("store/real.sig", &link).unwrap();
    let old = std::fs::read(&target).unwrap();
    let (code, stdout, stderr) = run(d.path(), &[&SIGN[..], &["--force"]].concat());
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout.contains("Signature:   checksums.txt.sig\n"),
        "{stdout}"
    );
    assert_eq!(
        std::fs::read_link(&link).unwrap(),
        Path::new("store/real.sig")
    );
    assert!(std::fs::read(&target).unwrap() != old, "target not updated");
    assert_eq!(std::fs::read_dir(&store).unwrap().count(), 1);
    assert_eq!(run(d.path(), &VERIFY).0, 0);
}

#[test]
fn force_refuses_a_destination_that_is_not_a_regular_file() {
    let d = with_key();
    let other = tempdir().unwrap();
    let path = |n: &str| other.path().join(n);
    std::fs::create_dir(path("dir")).unwrap();
    std::os::unix::fs::symlink("missing", path("dangling")).unwrap();
    let made = Command::new("mkfifo").arg(path("fifo")).output().unwrap();
    assert!(made.status.success(), "{made:?}");
    for (name, why) in [
        ("dir", "it is not a regular file"),
        ("fifo", "it is not a regular file"),
        ("dangling", "it is a symlink that points to no file"),
    ] {
        let out = path(name).to_str().unwrap().to_string();
        let kind = || std::fs::symlink_metadata(&out).unwrap().file_type();
        let before = kind();
        refused(
            d.path(),
            &[&SIGN[..], &["--force", "--out", &out]].concat(),
            &format!("refusing to overwrite {out}: {why}; nothing was written"),
        );
        assert_eq!(kind(), before, "{name}");
        assert_eq!(std::fs::read_dir(other.path()).unwrap().count(), 3);
    }
}

/// A new signature follows the umask; a replaced one keeps its permission bits.
#[test]
fn signature_permissions() {
    let d = with_key();
    let sig = d.path().join("checksums.txt.sig");
    let mode = || std::fs::metadata(&sig).unwrap().permissions().mode() & 0o777;
    let out = Command::new("sh")
        .args(["-c", "umask 027; exec \"$0\" \"$@\""])
        .arg(env!("CARGO_BIN_EXE_latticeshield"))
        .args(SIGN)
        .current_dir(d.path())
        .timeout(TEST_TIMEOUT)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(mode(), 0o640);
    for bits in [0o600, 0o444, 0o664] {
        std::fs::set_permissions(&sig, std::fs::Permissions::from_mode(bits)).unwrap();
        let old = std::fs::read(&sig).unwrap();
        assert_eq!(run(d.path(), &[&SIGN[..], &["--force"]].concat()).0, 0);
        assert!(std::fs::read(&sig).unwrap() != old, "not replaced");
        assert_eq!(mode(), bits, "{bits:o}");
    }
}

/// `refused` compares the whole tree: no signature and no temporary file is left.
#[test]
fn a_failed_write_leaves_everything_as_it_was() {
    let d = with_signature();
    let ro = d.path().join("ro");
    std::fs::create_dir(&ro).unwrap();
    std::fs::copy(d.path().join("checksums.txt.sig"), ro.join("old.sig")).unwrap();
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
    let mut cases = vec![("missing/new.sig", "No such file or directory (os error 2)")];
    if still_writable(&ro) {
        eprintln!("skipped: a 0555 directory is still writable (running as root)");
    } else {
        cases.push(("ro/new.sig", "Permission denied (os error 13)"));
        cases.push(("ro/old.sig", "Permission denied (os error 13)"));
    }
    for (out, why) in cases {
        refused(
            d.path(),
            &[&SIGN[..], &["--force", "--out", out]].concat(),
            &format!("writing {out}: {why}"),
        );
    }
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A FIFO is refused at once, with or without a writer; a symlink to a regular file
/// is followed.
#[test]
fn only_regular_files_are_read() {
    let d = with_signature();
    let other = tempdir().unwrap();
    let fifo = other.path().join("fifo");
    let made = Command::new("mkfifo").arg(&fifo).output().unwrap();
    assert!(made.status.success(), "{made:?}");
    let fifo = fifo.to_str().unwrap();
    let message = format!("{fifo}: not a regular file");
    let check = || {
        for args in [
            [&SIGN[..4], &[fifo, "--out", "new.sig"], &SIGN[5..]].concat(),
            [
                &VERIFY[..4],
                &[fifo, "--sig", "checksums.txt.sig"],
                &VERIFY[5..],
            ]
            .concat(),
            [&VERIFY[..], &["--sig", fifo]].concat(),
        ] {
            refused(d.path(), &args, &message);
        }
    };
    check();
    // Opening for reading and writing does not wait for a reader.
    let writer = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(fifo)
        .unwrap();
    check();
    drop(writer);

    for name in ["checksums.txt", "checksums.txt.sig"] {
        std::fs::rename(d.path().join(name), other.path().join(name)).unwrap();
        std::os::unix::fs::symlink(other.path().join(name), d.path().join(name)).unwrap();
    }
    let (code, _, stderr) = run(d.path(), &VERIFY);
    assert_eq!(code, 0, "{stderr}");
}

#[test]
fn two_signatures_of_one_file_differ_and_both_verify() {
    let d = with_signature();
    let second = [&SIGN[..], &["--out", "second.sig"]].concat();
    assert_eq!(run(d.path(), &second).0, 0);
    let read = |n: &str| std::fs::read(d.path().join(n)).unwrap();
    let (a, b) = (read("checksums.txt.sig"), read("second.sig"));
    let header = a.len() - 4627;
    assert_eq!(a[..header], b[..header]);
    assert!(a[header..] != b[header..]);
    assert_eq!(run(d.path(), &VERIFY).0, 0);
    let verify = [&VERIFY[..], &["--sig", "second.sig"]].concat();
    assert_eq!(run(d.path(), &verify).0, 0);
}

#[test]
fn a_signature_of_another_file_is_refused_as_tampered() {
    let d = with_signature();
    std::fs::write(d.path().join("other.txt"), b"other\n").unwrap();
    let sign_other = [&SIGN[..4], &["other.txt"], &SIGN[5..]].concat();
    assert_eq!(run(d.path(), &sign_other).0, 0);
    let args = [&VERIFY[..], &["--sig", "other.txt.sig"]].concat();
    refused(d.path(), &args, TAMPERED);
}

/// No command prints the seed or writes it to another file.
#[test]
fn the_signing_key_never_leaves_its_file() {
    let d = with_signature();
    let sk = keyfile::load_signing_key(&d.path().join("release.sk")).unwrap();
    let hex: String = sk.seed().iter().map(|b| format!("{b:02x}")).collect();
    std::fs::rename(
        d.path().join("checksums.txt.sig"),
        d.path().join("first.sig"),
    )
    .unwrap();
    let as_vk = [
        "release",
        "verify",
        "--vk",
        "release.sk",
        "checksums.txt",
        "--tag",
        TAG,
    ];
    for (args, exit) in [(&SIGN, 0), (&SIGN, 1), (&VERIFY, 0), (&as_vk, 1)] {
        let (code, stdout, stderr) = run(d.path(), args);
        assert_eq!(code, exit, "{args:?}: {stderr}");
        assert!(!(stdout + &stderr).to_lowercase().contains(&hex));
    }
    for (path, _, content) in snapshot(d.path()) {
        let holds = content.windows(32).any(|w| w == sk.seed());
        assert_eq!(holds, path.ends_with("release.sk"), "{}", path.display());
    }
}

#[test]
fn help_describes_the_commands() {
    let d = tempdir().unwrap();
    for (args, texts) in [
        (
            &["keygen", "release", "--help"][..],
            &["release.sk (0600)", "ML-DSA-87", "--force"][..],
        ),
        (
            &["release", "sign", "--help"],
            &[
                "--sk <SK>",
                "--tag <TAG>",
                "--out <OUT>",
                "--force",
                "16 MiB",
                "<PATH>.sig",
            ],
        ),
        (
            &["release", "verify", "--help"],
            &[
                "--vk <VK>",
                "--tag <TAG>",
                "--sig <SIG>",
                "<PATH>.sig",
                "fingerprint",
            ],
        ),
    ] {
        let (code, stdout, _) = run(d.path(), args);
        assert_eq!(code, 0, "{args:?}");
        for t in texts {
            assert!(stdout.contains(t), "{args:?} lacks {t}: {stdout}");
        }
    }
    let (_, banner, _) = run(d.path(), &[]);
    for t in ["keygen release <dir>", "release sign", "release verify"] {
        assert!(banner.contains(t), "{banner}");
    }
}
