//! `keygen release`, `release sign` and `release verify` through the real binary.

use assert_cmd::Command;
use latticeshield_crypto::keyfile;
use latticeshield_crypto::suite::SignatureAlgorithm;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tempfile::{tempdir, TempDir};

/// A hung CLI is killed.
const TEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
const CHECKSUMS: &[u8] = b"aa11  bin-linux \r\nbb22  mac\n";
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

/// Name, mode and content of every file in `dir`, sorted by name.
fn snapshot(dir: &Path) -> Vec<(PathBuf, u32, Vec<u8>)> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let path = e.unwrap().path();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            let content = std::fs::read(&path).unwrap();
            (path, mode, content)
        })
        .collect();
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

const SIGN: [&str; 5] = ["release", "sign", "--sk", "release.sk", "checksums.txt"];
const VERIFY: [&str; 5] = ["release", "verify", "--vk", "release.vk", "checksums.txt"];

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
            "Signed:      checksums.txt\nSignature:   checksums.txt.sig\nFingerprint: SHA-384:{id}\n"
        )
    );
    let sig_path = d.path().join("checksums.txt.sig");
    assert_eq!(std::fs::read(&sig_path).unwrap().len(), 4680);
    let after = snapshot(d.path());
    assert_eq!(after.len(), 4);
    assert!(before.iter().all(|f| after.contains(f)), "a file changed");

    let user = tempdir().unwrap();
    for name in ["release.vk", "checksums.txt", "checksums.txt.sig"] {
        std::fs::copy(d.path().join(name), user.path().join(name)).unwrap();
    }
    let good = |sig: &str| {
        format!(
            "Valid release signature\nFile:        checksums.txt\nSignature:   {sig}\nFingerprint: SHA-384:{id}\n"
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
    for i in (53..original.len()).step_by(211).chain([4679]) {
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
    for v in [
        &original[..0],
        &original[..4],
        &original[..52],
        &original[..4679],
        &extended,
    ] {
        std::fs::write(&path, v).unwrap();
        refused(
            d.path(),
            &VERIFY,
            &format!(
                "checksums.txt.sig: malformed release signature file: {} bytes, expected 4680",
                v.len()
            ),
        );
    }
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
    let args = ["release", "verify", "--vk", "other.vk", "checksums.txt"];
    refused(d.path(), &args, &message);
    // Not reported as a tampered file even when the file changed too.
    std::fs::write(d.path().join("checksums.txt"), b"changed").unwrap();
    refused(d.path(), &args, &message);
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
        ],
        &format!("small.sk: {why}"),
    );
    refused(
        d.path(),
        &["release", "verify", "--vk", "small.vk", "checksums.txt"],
        &format!("small.vk: {why}"),
    );
}

#[test]
fn unusable_key_files_are_refused() {
    let d = with_key();
    std::fs::write(d.path().join("raw"), b"not a key file").unwrap();
    let sign = |sk| ["release", "sign", "--sk", sk, "checksums.txt"];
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
        &["release", "verify", "--vk", "raw", "checksums.txt"],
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
    assert_eq!(std::fs::read(d.path().join("custom")).unwrap().len(), 4680);
    assert!(old == std::fs::read(d.path().join("checksums.txt.sig")).unwrap());
    let verify = [&VERIFY[..], &["--sig", "custom"]].concat();
    assert_eq!(run(d.path(), &verify).0, 0);
}

/// `--force` replaces an old signature, never the signing key or the signed file.
#[test]
fn force_never_overwrites_the_inputs() {
    let d = with_key();
    std::os::unix::fs::symlink("release.sk", d.path().join("link")).unwrap();
    for (out, input) in [
        ("release.sk", "release.sk"),
        ("./release.sk", "release.sk"),
        ("link", "release.sk"),
        ("checksums.txt", "checksums.txt"),
    ] {
        refused(
            d.path(),
            &[&SIGN[..], &["--force", "--out", out]].concat(),
            &format!("--out {out} is the input {input}; nothing was written"),
        );
    }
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
    let as_vk = ["release", "verify", "--vk", "release.sk", "checksums.txt"];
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
                "--out <OUT>",
                "--force",
                "16 MiB",
                "<PATH>.sig",
            ],
        ),
        (
            &["release", "verify", "--help"],
            &["--vk <VK>", "--sig <SIG>", "<PATH>.sig", "fingerprint"],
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
