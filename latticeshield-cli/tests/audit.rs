//! `keygen audit` and `audit verify` through the real binary. The logs are the one made
//! with OpenSSL for the audit crate, with known keys, and changes to it; only
//! `the_generated_keys_sign_and_check_a_log` makes (slow) signatures.

use assert_cmd::Command;
use latticeshield_audit::keys::{self, SigningKeys, SlhSigningKey};
use latticeshield_audit::AuditLog;
use latticeshield_crypto::keyfile;
use latticeshield_crypto::sig::SigningKey;
use latticeshield_crypto::suite::SignatureAlgorithm;
use rand_core::{CryptoRng, OsRng, RngCore};
use serde_json::Map;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use tempfile::{tempdir, TempDir};

/// A hung CLI is killed.
const TEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
const TS: &str = "2027-02-03T04:05:06Z";
/// Genesis, two events, a checkpoint, one event.
const LOG: &str = include_str!("../../latticeshield-audit/tests/vectors/openssl_log.jsonl");
const LOG_ID: &str = "55555555555555555555555555555555";
const FILES: [(&str, u32); 4] = [
    ("audit-mldsa.sk", 0o600),
    ("audit-mldsa.vk", 0o644),
    ("audit-slh.sk", 0o600),
    ("audit-slh.vk", 0o644),
];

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

/// Name, mode and content of the files in `dir`, sorted by name.
fn snapshot(dir: &Path) -> Vec<(String, u32, Vec<u8>)> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            let mode = e.metadata().unwrap().permissions().mode() & 0o777;
            let name = e.file_name().into_string().unwrap();
            (name, mode, std::fs::read(e.path()).unwrap())
        })
        .collect();
    files.sort();
    files
}

/// Requires exit 1, nothing on stdout, exactly `Error: <message>` on stderr and `dir`
/// unchanged.
#[track_caller]
fn refused(dir: &Path, args: &[&str], message: &str) {
    let before = snapshot(dir);
    let (code, stdout, stderr) = run(dir, args);
    assert_eq!(stderr, format!("Error: {message}\n"), "{args:?}");
    assert_eq!((code, stdout.as_str()), (1, ""), "{args:?}");
    assert!(snapshot(dir) == before, "{args:?}: files changed");
}

/// The bytes that generate the SLH-DSA key of `LOG`, as in `audit_log.py`.
struct Seeds;

impl RngCore for Seeds {
    fn next_u32(&mut self) -> u32 {
        unimplemented!()
    }
    fn next_u64(&mut self) -> u64 {
        unimplemented!()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for (part, byte) in dest.chunks_mut(32).zip([0x51, 0x52, 0x53]) {
            part.fill(byte);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for Seeds {}

/// A directory with the public keys of `LOG` and `log` as `audit.jsonl`.
fn with_log(log: &str) -> TempDir {
    static SLH: OnceLock<keys::SlhVerifyingKey> = OnceLock::new();
    let slh = SLH.get_or_init(|| SlhSigningKey::generate(&mut Seeds).verifying_key());
    let ml = SigningKey::from_seed(SignatureAlgorithm::MlDsa87, &[0x54; 32]).unwrap();
    let d = tempdir().unwrap();
    keys::save_verifying_key(&d.path().join("audit-slh.vk"), slh).unwrap();
    keyfile::save_verifying_key(&d.path().join("audit-mldsa.vk"), &ml.verifying_key()).unwrap();
    std::fs::write(d.path().join("audit.jsonl"), log).unwrap();
    d
}

const VERIFY: [&str; 7] = [
    "audit",
    "verify",
    "--slh-vk",
    "audit-slh.vk",
    "--mldsa-vk",
    "audit-mldsa.vk",
    "audit.jsonl",
];

/// The first `n` lines of `LOG`.
fn lines(n: usize) -> String {
    LOG.split_inclusive('\n').take(n).collect()
}

/// The head that the checkpoint of `LOG` signs.
fn signed_head() -> &'static str {
    let at = LOG.find("\"head\":\"").unwrap() + 8;
    &LOG[at..at + 96]
}

fn valid(lines: u64, checkpoints: u64, last: u64, head: &str, unsigned: u64) -> String {
    format!(
        "Valid audit log\n\
         File:                 audit.jsonl\n\
         Log id:               {LOG_ID}\n\
         Lines:                {lines}\n\
         Checkpoints:          {checkpoints}\n\
         Last checkpoint line: {last}\n\
         Last checkpoint head: {head}\n\
         Unsigned lines:       {unsigned} (after the last checkpoint, chained but not signed yet)\n"
    )
}

#[test]
fn a_valid_log_is_described() {
    for (n, unsigned) in [(5, 1), (4, 0)] {
        let d = with_log(&lines(n));
        // The command only reads.
        let log = d.path().join("audit.jsonl");
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o444)).unwrap();
        let before = snapshot(d.path());
        assert_eq!(
            run(d.path(), &VERIFY),
            (
                0,
                valid(n as u64, 1, 4, signed_head(), unsigned),
                String::new()
            )
        );
        assert!(snapshot(d.path()) == before);
    }
}

#[test]
fn the_expected_checkpoint_must_be_in_the_log() {
    let d = with_log(LOG);
    let head = signed_head();
    let expect = |id: &str, seq: &str, head: &str| {
        let extra = [
            "--expect-log-id",
            id,
            "--expect-seq",
            seq,
            "--expect-head",
            head,
        ];
        [&VERIFY[..], &extra]
            .concat()
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
    };
    fn strs(args: &[String]) -> Vec<&str> {
        args.iter().map(|s| &s[..]).collect()
    }
    let good = expect(LOG_ID, "4", head);
    assert_eq!(
        run(d.path(), &strs(&good)),
        (0, valid(5, 1, 4, head, 1), String::new())
    );
    let other_head = "00".repeat(48);
    for (args, message) in [
        (
            expect(&"66".repeat(16), "4", head),
            "line 1: the log id is not the one of the expected checkpoint",
        ),
        (
            expect(LOG_ID, "9", head),
            "line 6: the expected checkpoint at line 9 is not in the log",
        ),
        (
            expect(LOG_ID, "3", head),
            "line 3: the expected checkpoint at line 3 is not in the log",
        ),
        (
            expect(LOG_ID, "4", &other_head),
            "line 4: the checkpoint covers other lines than the expected one",
        ),
    ] {
        refused(d.path(), &strs(&args), &format!("audit.jsonl: {message}"));
    }
    // A log cut before the expected checkpoint passes without it (exit 1 only because it
    // is unsigned) and is named as cut with it.
    std::fs::write(d.path().join("audit.jsonl"), lines(3)).unwrap();
    refused(
        d.path(),
        &strs(&good),
        "audit.jsonl: line 4: the expected checkpoint at line 4 is not in the log",
    );
}

#[test]
fn the_expected_checkpoint_is_given_whole_and_well_formed() {
    let d = with_log(LOG);
    let (id, head) = (
        ["--expect-log-id", LOG_ID],
        ["--expect-head", signed_head()],
    );
    let seq = ["--expect-seq", "4"];
    let usage = |extra: &[&str]| {
        let (code, stdout, stderr) = run(d.path(), &[&VERIFY[..], extra].concat());
        assert_eq!((code, stdout.as_str()), (2, ""), "{extra:?}");
        stderr
    };
    for (given, missing) in [
        (vec![id], [seq[0], head[0]].as_slice()),
        (vec![seq], &[id[0], head[0]]),
        (vec![head], &[id[0], seq[0]]),
        (vec![id, seq], &[head[0]]),
        (vec![id, head], &[seq[0]]),
        (vec![seq, head], &[id[0]]),
    ] {
        let stderr = usage(&given.concat());
        assert!(
            stderr.contains("the following required arguments were not provided"),
            "{stderr}"
        );
        for m in missing {
            assert!(stderr.contains(&format!("\n  {m} <")), "{m}: {stderr}");
        }
    }
    let (short, sign) = (&LOG_ID[1..], format!("+{}", &LOG_ID[1..]));
    for bad in [short, "", &sign, &"5g".repeat(16), &"é5".repeat(16)[..32]] {
        let stderr = usage(&[&["--expect-log-id", bad][..], &seq, &head].concat());
        assert!(
            stderr.contains("for '--expect-log-id <HEX>': expected 32 hex digits"),
            "{stderr}"
        );
    }
    let stderr = usage(&[&id[..], &seq, &["--expect-head", LOG_ID]].concat());
    assert!(
        stderr.contains("for '--expect-head <HEX>': expected 96 hex digits"),
        "{stderr}"
    );
}

#[test]
fn a_damaged_log_names_the_first_bad_line() {
    let changed = LOG.replace("192.0.2.7", "192.0.2.9");
    assert_ne!(changed, LOG);
    let removed = [lines(1), LOG[lines(2).len()..].to_owned()].concat();
    for (log, message) in [
        (changed, "line 3: `prev` does not match the lines before it"),
        (removed, "line 2: sequence number 3, expected 2"),
        (
            String::new(),
            "line 1: the log does not start with a genesis line",
        ),
        (
            LOG[..lines(4).len() + 9].to_owned(),
            "line 5: incomplete last line of 9 bytes (a crash, a cut, or a line being written right now: if the log is in use, check it again)",
        ),
    ] {
        let d = with_log(&log);
        refused(d.path(), &VERIFY, &format!("audit.jsonl: {message}"));
    }
}

#[test]
fn a_log_without_a_checkpoint_is_valid_but_unsigned() {
    for (n, count) in [(1, "1 line"), (3, "3 lines")] {
        let d = with_log(&lines(n));
        refused(
            d.path(),
            &VERIFY,
            &format!("audit.jsonl: valid but unsigned: {count} correctly chained and no checkpoint, so no signature proves who wrote the log"),
        );
    }
}

#[test]
fn wrong_keys_and_unusable_files_are_refused() {
    let d = with_log(LOG);
    let p = |n: &str| d.path().join(n);
    let other_slh = [&b"LSA1\x02\x01"[..], &[7; 64]].concat();
    std::fs::write(p("other-slh.vk"), other_slh).unwrap();
    let save = latticeshield_bridge::identity::save_key_pair;
    save(d.path(), "other", SignatureAlgorithm::MlDsa87).unwrap();
    save(d.path(), "small", SignatureAlgorithm::MlDsa65).unwrap();
    let made = std::process::Command::new("mkfifo").arg(p("fifo")).status();
    assert!(made.unwrap().success());
    let (slh, ml, log) = ("audit-slh.vk", "audit-mldsa.vk", "audit.jsonl");
    for (slh, ml, log, message) in [
        (
            "other-slh.vk",
            ml,
            log,
            "audit.jsonl: line 1: the log was made with another SLH-DSA key",
        ),
        (
            slh,
            "other.vk",
            log,
            "audit.jsonl: line 1: the log was made with another ML-DSA key",
        ),
        (
            slh,
            "small.vk",
            log,
            "small.vk: the audit log needs an ML-DSA-87 key, got MlDsa65",
        ),
        (
            ml,
            ml,
            log,
            "audit-mldsa.vk: not a LatticeShield audit (SLH-DSA) key file",
        ),
        (
            slh,
            slh,
            log,
            "audit-slh.vk: not a LatticeShield v2 key file (missing header); regenerate the key",
        ),
        (
            slh,
            "other.sk",
            log,
            "other.sk: expected a Verifying key file, found a Signing key file",
        ),
        (
            "missing",
            ml,
            log,
            "missing: No such file or directory (os error 2)",
        ),
        (
            slh,
            ml,
            "missing",
            "missing: No such file or directory (os error 2)",
        ),
        (slh, ml, ".", ".: not a regular file"),
        // Would wait for a writer.
        (slh, ml, "fifo", "fifo: not a regular file"),
    ] {
        let args = ["audit", "verify", "--slh-vk", slh, "--mldsa-vk", ml, log];
        let (code, stdout, stderr) = run(d.path(), &args);
        assert_eq!(stderr, format!("Error: {message}\n"));
        assert_eq!((code, stdout.as_str()), (1, ""), "{message}");
    }
}

#[test]
fn keygen_audit_writes_both_pairs() {
    let d = tempdir().unwrap();
    let (code, stdout, stderr) = run(d.path(), &["keygen", "audit", "keys"]);
    assert_eq!((code, stderr.as_str()), (0, ""));
    let dir = d.path().join("keys");
    let files = snapshot(&dir);
    let found: Vec<_> = files.iter().map(|(n, m, _)| (&n[..], *m)).collect();
    assert_eq!(found, FILES);
    let slh_vk = keys::load_verifying_key(&dir.join("audit-slh.vk")).unwrap();
    let ml_vk = keyfile::load_verifying_key(&dir.join("audit-mldsa.vk")).unwrap();
    assert_eq!(
        stdout,
        format!(
            "Audit log key pairs generated:\n  \
             SLH-DSA signing key:    keys/audit-slh.sk (0600, keep it secret)\n  \
             SLH-DSA verifying key:  keys/audit-slh.vk (0644, checks the log)\n  \
             Algorithm:              SLH-DSA-SHA2-256s\n  \
             Fingerprint:            SHA-384:{}\n  \
             ML-DSA signing key:     keys/audit-mldsa.sk (0600, keep it secret)\n  \
             ML-DSA verifying key:   keys/audit-mldsa.vk (0644, checks the log)\n  \
             Algorithm:              ML-DSA-87\n  \
             Fingerprint:            SHA-384:{}\n",
            keys::fingerprint(&slh_vk),
            keyfile::fingerprint(&ml_vk)
        )
    );

    refused(
        &dir,
        &["keygen", "audit", "../keys"],
        "refusing to overwrite ../keys/audit-slh.sk, ../keys/audit-slh.vk, ../keys/audit-mldsa.sk, ../keys/audit-mldsa.vk; nothing was written (use --force to overwrite)",
    );
    let (code, _, stderr) = run(d.path(), &["keygen", "audit", "keys", "--force"]);
    assert_eq!((code, stderr.as_str()), (0, ""));
    let new = snapshot(&dir);
    assert_eq!(new.len(), 4);
    for (old, new) in files.iter().zip(&new) {
        assert_eq!((&old.0, old.1), (&new.0, new.1));
        assert!(old.2 != new.2, "{} was not replaced", old.0);
    }
}

#[test]
fn keygen_audit_refuses_when_any_file_exists() {
    for (name, _) in FILES {
        let d = tempdir().unwrap();
        std::os::unix::fs::symlink("nowhere", d.path().join(name)).unwrap();
        let (code, stdout, stderr) = run(d.path(), &["keygen", "audit", "."]);
        assert_eq!(
            stderr,
            format!("Error: refusing to overwrite ./{name}; nothing was written (use --force to overwrite)\n")
        );
        assert_eq!((code, stdout.as_str()), (1, ""));
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 1);
    }
    let d = tempdir().unwrap();
    std::fs::write(d.path().join("file"), b"x").unwrap();
    refused(
        d.path(),
        &["keygen", "audit", "file/keys"],
        "creating directory file/keys: Not a directory (os error 20)",
    );
}

/// The key files work in the writer, and the log can be checked while the writer has it
/// open.
#[test]
fn the_generated_keys_sign_and_check_a_log() {
    let d = tempdir().unwrap();
    assert_eq!(run(d.path(), &["keygen", "audit", "."]).0, 0);
    let p = |n: &str| d.path().join(n);
    let slh = keys::load_signing_key(&p("audit-slh.sk")).unwrap();
    let ml = keyfile::load_signing_key(&p("audit-mldsa.sk")).unwrap();
    let keys = Arc::new(SigningKeys::new(slh, ml).unwrap());
    let mut log = AuditLog::open(&p("audit.jsonl"), keys, TS, &mut OsRng).unwrap();
    log.append(TS, "auth_failure", &Map::new()).unwrap();
    let checkpoint = log.checkpoint(TS, &mut OsRng).unwrap();
    log.append(TS, "rotation", &Map::new()).unwrap();
    log.append(TS, "rotation", &Map::new()).unwrap();
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let (id, head) = (hex(&log.state().log_id.unwrap()), hex(&checkpoint.head));
    let expected = valid(5, 1, 3, &head, 2).replace(LOG_ID, &id);
    let witnessed = [
        "--expect-log-id",
        &id,
        "--expect-seq",
        "3",
        "--expect-head",
        &head,
    ];
    for args in [VERIFY.to_vec(), [&VERIFY[..], &witnessed].concat()] {
        assert_eq!(run(d.path(), &args), (0, expected.clone(), String::new()));
    }
    // The reader did not disturb the writer.
    assert_eq!(log.append(TS, "rotation", &Map::new()).unwrap(), 6);
}

#[test]
fn help_describes_the_commands() {
    let d = tempdir().unwrap();
    for (args, texts) in [
        (
            &["keygen", "audit", "--help"][..],
            &[
                "audit-slh.sk",
                "audit-mldsa.sk",
                "0600",
                "ML-DSA-87",
                "--force",
            ][..],
        ),
        (
            &["audit", "verify", "--help"],
            &[
                "--slh-vk <FILE>",
                "--mldsa-vk <FILE>",
                "--expect-log-id <HEX>",
                "--expect-seq <N>",
                "--expect-head <HEX>",
                "<LOG>",
                "outside this host",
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
    for t in ["keygen audit <dir>", "audit verify"] {
        assert!(banner.contains(t), "{banner}");
    }
}
