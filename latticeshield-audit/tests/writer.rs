//! The writer: appending, refusals, recovery and reopening. Only the first test makes
//! signatures (three); the others start from the log signed by OpenSSL.
#![cfg(unix)]

mod common;

use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

use common::*;
use latticeshield_audit::keys::{SigningKeys, SlhSigningKey};
use latticeshield_audit::{verify, AuditLog, Failure, FailureKind, LogError, Report, MAX_LINE_LEN};
use latticeshield_crypto::sig;
use latticeshield_crypto::suite::SignatureAlgorithm;
use rand_core::{CryptoRng, OsRng, RngCore};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha384};

const TS: &str = "2027-02-03T04:05:06Z";

fn data(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        v => panic!("not an object: {v}"),
    }
}

fn open(path: &Path) -> Result<AuditLog, LogError> {
    AuditLog::open(path, signing_keys(), TS, &mut OsRng)
}

fn recover(path: &Path, ts: &str) -> Result<AuditLog, LogError> {
    AuditLog::recover(path, signing_keys(), ts, &mut OsRng)
}

fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap()
}

fn check(path: &Path) -> Report {
    verify(&read(path)[..], &public_keys(), None).unwrap()
}

/// A private scratch file with these bytes.
fn file(d: &Scratch, name: &str, bytes: &[u8]) -> PathBuf {
    let p = d.path(name);
    write_private(&p, bytes);
    p
}

/// What the last lines of a log say, without `prev`.
fn last_lines(path: &Path, n: usize) -> Vec<Value> {
    let text = String::from_utf8(read(path)).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let values = lines[lines.len() - n..].iter().map(|l| {
        let mut v: Value = serde_json::from_str(l).unwrap();
        v.as_object_mut().unwrap().remove("prev").unwrap();
        v
    });
    values.collect()
}

#[test]
fn a_new_log_is_signed_closed_and_continued() {
    let d = Scratch::new();
    let p = d.path("audit.jsonl");
    // Every random byte comes from here: 16 for the log id, 64 for a checkpoint.
    let mut rng = Counting::default();
    let mut log = AuditLog::open(&p, signing_keys(), TS, &mut rng).unwrap();
    assert_eq!(rng.0, 16);
    let r = check(&p);
    assert_eq!((r.failure, r.lines, r.checkpoints.len()), (None, 1, 0));
    assert_eq!(*log.state(), r);
    let first = data(json!({"peer": "192.0.2.7"}));
    assert_eq!(log.append(TS, "auth_failure", &first).unwrap(), 2);
    let before = check(&p);
    let (unsigned, rng_before) = (read(&p), rng.clone());
    let checkpoint = log.checkpoint("2027-02-03T04:05:07.5Z", &mut rng).unwrap();
    assert_eq!(rng.0, 16 + 64);
    let signed = read(&p);
    assert_eq!((checkpoint.seq, Some(checkpoint.head)), (3, before.head));
    assert_eq!(log.append(TS, "rotation", &Map::new()).unwrap(), 4);
    let r = check(&p);
    assert_eq!((r.failure, r.last_checkpoint()), (None, Some(checkpoint)));
    assert_eq!((r.covered_seq(), r.unsigned_lines()), (Some(2), 1));
    let last = log.close(TS, &mut rng).unwrap();
    assert_eq!(rng.0, 16 + 2 * 64);
    assert_eq!((last.seq, Some(last.head)), (5, r.head));
    let closed = check(&p);
    assert_eq!(
        (closed.failure, closed.lines, closed.checkpoints.len()),
        (None, 5, 2)
    );
    assert_eq!(closed.checkpoints, [checkpoint, last]);
    assert_eq!(closed.unsigned_lines(), 0);

    // The exact text of an event line.
    let text = String::from_utf8(read(&p)).unwrap();
    let expected = format!(
        r#"{{"seq":2,"ts":"{TS}","kind":"auth_failure","data":{{"peer":"192.0.2.7"}},"prev":""#
    );
    assert!(
        text.lines().nth(1).unwrap().starts_with(&expected),
        "{text:.900}"
    );

    // Opened again: nothing is written until an append, and closing a log whose last
    // line is a checkpoint adds no other.
    let bytes = read(&p);
    let mut unused = Counting::default();
    let log = AuditLog::open(&p, signing_keys(), TS, &mut unused).unwrap();
    assert_eq!(log.close(TS, &mut unused).unwrap(), last);
    assert_eq!(unused.0, 0);
    assert_eq!(read(&p), bytes);
    let mut log = open(&p).unwrap();
    assert_eq!(log.append(TS, "start", &Map::new()).unwrap(), 6);
    assert_eq!(read(&p)[..bytes.len()], bytes, "old lines untouched");
    let r = check(&p);
    assert_eq!((r.failure, r.lines, r.log_id), (None, 6, closed.log_id));

    // The same lines and random bytes give the same checkpoint: nothing else is random.
    let again = file(&d, "again.jsonl", &unsigned);
    let mut log = open(&again).unwrap();
    let mut rng = rng_before;
    log.checkpoint("2027-02-03T04:05:07.5Z", &mut rng).unwrap();
    assert!(read(&again) == signed);

    // Every log has its own id.
    let q = d.path("other.jsonl");
    drop(open(&q).unwrap());
    assert_ne!(check(&q).log_id, r.log_id);
}

#[test]
fn a_log_made_elsewhere_is_continued() {
    let d = Scratch::new();
    let p = file(&d, "audit.jsonl", OPENSSL_LOG);
    let mut log = open(&p).unwrap();
    assert_eq!(read(&p), OPENSSL_LOG, "opening writes nothing");
    assert_eq!(log.append(TS, "k", &data(json!({"n": 1.5}))).unwrap(), 6);
    let bytes = read(&p);
    assert_eq!(bytes[..OPENSSL_LOG.len()], *OPENSSL_LOG);
    let r = check(&p);
    assert_eq!((r.failure, r.lines, r.unsigned_lines()), (None, 6, 2));
    assert_eq!(*log.state(), r);
}

#[test]
fn a_refused_append_changes_nothing() {
    let d = Scratch::new();
    let p = file(&d, "audit.jsonl", OPENSSL_LOG);
    let mut log = open(&p).unwrap();
    for kind in ["genesis", "checkpoint", "recovered"] {
        let e = log.append(TS, kind, &Map::new()).unwrap_err();
        assert!(
            matches!(&e, LogError::ReservedKind(k) if k == kind),
            "{e:?}"
        );
    }
    for ts in ["", "now", "2027-02-03T04:05:06+01:00"] {
        let e = log.append(ts, "k", &Map::new()).unwrap_err();
        assert!(
            matches!(&e, LogError::InvalidTimestamp(t) if t == ts),
            "{e:?}"
        );
        let e = log.checkpoint(ts, &mut OsRng).unwrap_err();
        assert!(
            matches!(&e, LogError::InvalidTimestamp(t) if t == ts),
            "{e:?}"
        );
    }
    // Deeper than the verifier (serde_json) reads.
    let deep = (0..200).fold(json!({}), |v, _| json!({ "a": v }));
    let e = log.append(TS, "k", &data(deep)).unwrap_err();
    assert!(
        matches!(e, LogError::Refused(FailureKind::MalformedLine)),
        "{e:?}"
    );
    // The longest line fits, one byte more does not.
    let empty = format!(
        r#"{{"seq":6,"ts":"{TS}","kind":"k","data":{{"p":""}},"prev":"{}"}}"#,
        "0".repeat(96)
    );
    let padded = |len: usize| data(json!({"p": "x".repeat(len - empty.len())}));
    let long = MAX_LINE_LEN + 1;
    let e = log.append(TS, "k", &padded(long)).unwrap_err();
    assert!(matches!(e, LogError::LineTooLong(n) if n == long), "{e:?}");
    assert_eq!(read(&p), OPENSSL_LOG, "refused lines are not written");
    // The log still works.
    assert_eq!(log.append(TS, "k", &padded(MAX_LINE_LEN)).unwrap(), 6);
    assert_eq!(read(&p).len(), OPENSSL_LOG.len() + MAX_LINE_LEN + 1);
    let r = check(&p);
    assert_eq!((r.failure, r.lines), (None, 6));
}

#[test]
fn a_damaged_log_is_never_appended_to_nor_repaired() {
    let d = Scratch::new();
    let changed = {
        let text = std::str::from_utf8(OPENSSL_LOG).unwrap();
        text.replace("192.0.2.7", "192.0.2.9").into_bytes()
    };
    let cut_and_changed = &changed[..changed.len() - 1];
    let first_line = OPENSSL_LOG.iter().position(|b| *b == b'\n').unwrap() + 1;
    let wrong_prev = FailureKind::WrongPrev;
    for (what, bytes, line, kind) in [
        ("changed", &changed[..], 3, wrong_prev),
        ("changed and cut", cut_and_changed, 3, wrong_prev),
        (
            "no genesis",
            &OPENSSL_LOG[first_line..],
            1,
            FailureKind::MissingGenesis,
        ),
        ("another file", b"key = 1\n", 1, FailureKind::MalformedLine),
    ] {
        let p = file(&d, "damaged.jsonl", bytes);
        for result in [open(&p), recover(&p, TS)] {
            let e = result.err().expect("damaged log opened");
            assert!(
                matches!(&e, LogError::Damaged { path, failure }
                    if *path == p && *failure == Failure { line, kind }),
                "{what}: {e:?}"
            );
            assert_eq!(read(&p), bytes, "{what}");
        }
    }
}

fn sha384(bytes: &[u8]) -> String {
    let hash = Sha384::digest(bytes);
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Where the last line of `OPENSSL_LOG` starts.
fn last_line_start() -> usize {
    let lines = &OPENSSL_LOG[..OPENSSL_LOG.len() - 1];
    lines.iter().rposition(|b| *b == b'\n').unwrap() + 1
}

#[test]
fn an_incomplete_last_line_is_saved_and_removed_only_by_recover() {
    let start = last_line_start();
    let whole = OPENSSL_LOG.len() - start - 1;
    for tail in [1, whole / 2, whole] {
        let d = Scratch::new();
        let p = file(&d, "torn.jsonl", &OPENSSL_LOG[..start + tail]);
        let torn = read(&p);
        let e = open(&p).err().expect("torn log opened");
        let kind = FailureKind::IncompleteTail { bytes: tail };
        assert!(
            matches!(&e, LogError::Damaged { failure, .. } if *failure == Failure { line: 5, kind }),
            "{e:?}"
        );
        let e = recover(&p, "not a time").err().unwrap();
        assert!(matches!(e, LogError::InvalidTimestamp(_)), "{e:?}");
        assert_eq!(read(&p), torn, "refused calls change nothing");
        assert_eq!(d.entries(), ["torn.jsonl"]);

        let mut log = recover(&p, TS).unwrap();
        assert_eq!(read(&p)[..start], OPENSSL_LOG[..start]);
        let removed = &OPENSSL_LOG[start..start + tail];
        let event = json!({"seq": 5, "ts": TS, "kind": "recovered", "data": {
            "removed_bytes": tail,
            "removed_sha384": sha384(removed),
            "saved_as": "torn.jsonl.removed-5",
        }});
        assert_eq!(last_lines(&p, 1), [event]);
        assert_eq!(d.entries(), ["torn.jsonl", "torn.jsonl.removed-5"]);
        let side = d.path("torn.jsonl.removed-5");
        assert_eq!((read(&side), mode(&side)), (removed.to_vec(), 0o600));
        assert_eq!(log.append(TS, "k", &Map::new()).unwrap(), 6);
        let r = check(&p);
        assert_eq!((r.failure, r.lines, r.covered_seq()), (None, 6, Some(3)));
    }
}

#[test]
fn a_side_file_is_never_overwritten() {
    let d = Scratch::new();
    let (name, start) = ("torn.jsonl.removed-5", last_line_start());
    let p = file(&d, "torn.jsonl", &OPENSSL_LOG[..start + 9]);
    file(&d, name, b"kept");
    // Not even through a link that leads nowhere.
    symlink(d.path("nowhere"), d.path(&format!("{name}-2"))).unwrap();
    drop(recover(&p, TS).unwrap());
    assert_eq!(read(&d.path(name)), b"kept");
    let third = format!("{name}-3");
    assert_eq!(read(&d.path(&third)), OPENSSL_LOG[start..start + 9]);
    assert_eq!(last_lines(&p, 1)[0]["data"]["saved_as"], third.as_str());
    assert!(!d.path("nowhere").exists());
}

/// Nothing is removed from the log unless it was saved first.
#[test]
fn a_tail_that_cannot_be_saved_stays() {
    let d = Scratch::new();
    // A name so long that the one of the side file is longer than names can be.
    let p = file(&d, &"n".repeat(250), &OPENSSL_LOG[..OPENSSL_LOG.len() - 9]);
    let e = recover(&p, TS).err().unwrap();
    assert!(matches!(e, LogError::Io { .. }), "{e:?}");
    assert_eq!(read(&p), OPENSSL_LOG[..OPENSSL_LOG.len() - 9]);
    assert_eq!(d.entries().len(), 1);
}

#[test]
fn recover_does_not_touch_a_file_without_a_good_line() {
    let d = Scratch::new();
    let longest = vec![b'x'; MAX_LINE_LEN];
    for bytes in [&b"some other file"[..], b"x", &OPENSSL_LOG[..100], &longest] {
        let p = file(&d, "not-a-log", bytes);
        let e = recover(&p, TS).err().expect("recovered");
        assert!(
            matches!(&e, LogError::NotALog { path } if *path == p),
            "{e:?}"
        );
        let e = open(&p).err().expect("opened");
        assert!(matches!(&e, LogError::Damaged { .. }), "{e:?}");
        assert_eq!(read(&p), bytes);
        assert_eq!(d.entries(), ["not-a-log"]);
    }
}

#[test]
fn an_empty_file_is_started_again_only_by_recover_and_says_so() {
    let d = Scratch::new();
    let p = file(&d, "empty.jsonl", b"");
    let e = open(&p).err().expect("empty log opened");
    assert!(
        matches!(&e, LogError::Empty { path } if *path == p),
        "{e:?}"
    );
    assert_eq!(read(&p), b"");
    let mut rng = Counting::default();
    drop(AuditLog::recover(&p, signing_keys(), TS, &mut rng).unwrap());
    assert_eq!(rng.0, 16);
    let r = check(&p);
    assert_eq!((r.failure, r.lines), (None, 2));
    let lines = last_lines(&p, 2);
    assert_eq!(lines[0]["kind"], "genesis");
    let data = json!({"removed_bytes": 0, "removed_sha384": sha384(b""), "saved_as": null});
    assert_eq!(
        (&lines[1]["kind"], &lines[1]["data"]),
        (&json!("recovered"), &data)
    );
    assert_eq!(d.entries(), ["empty.jsonl"]);
    // Once started again it opens as any other log.
    assert_eq!(open(&p).unwrap().state().lines, 2);
}

#[test]
fn a_log_others_can_write_is_refused() {
    let d = Scratch::new();
    let p = file(&d, "audit.jsonl", OPENSSL_LOG);
    for m in [0o620, 0o602, 0o666] {
        set_mode(&p, m);
        for result in [open(&p), recover(&p, TS)] {
            let e = result.err().expect("opened");
            assert!(
                matches!(&e, LogError::InsecurePermissions { path, mode } if *path == p && *mode == m),
                "{e:?}"
            );
        }
    }
    assert_eq!(read(&p), OPENSSL_LOG);
    // Reading is the operator's choice.
    set_mode(&p, 0o644);
    assert!(open(&p).is_ok());
}

/// Every successful open has synced the directory: where that is impossible, open fails.
#[test]
fn the_directory_is_synced_on_every_open() {
    let d = Scratch::new();
    let p = file(&d, "audit.jsonl", OPENSSL_LOG);
    set_mode(&d.0, 0o300);
    if std::fs::File::open(&d.0).is_ok() {
        return; // root reads any directory
    }
    let results = [open(&p).err(), recover(&p, TS).err()];
    set_mode(&d.0, 0o700);
    for e in results {
        assert!(
            matches!(&e, Some(LogError::Io { reason, .. })
                if reason.kind() == std::io::ErrorKind::PermissionDenied),
            "{e:?}"
        );
    }
    assert_eq!(read(&p), OPENSSL_LOG);
    assert!(open(&p).is_ok());
}

#[test]
fn a_symlink_is_followed_to_an_existing_log_only() {
    let d = Scratch::new();
    std::fs::create_dir(d.path("real")).unwrap();
    let start = last_line_start();
    let real = file(&d, "real/audit.jsonl", &OPENSSL_LOG[..start + 5]);
    let link = d.path("link.jsonl");
    symlink(&real, &link).unwrap();
    // The side file goes next to the log, not next to the link.
    drop(recover(&link, TS).unwrap());
    assert_eq!(
        open(&link).unwrap().append(TS, "k", &Map::new()).unwrap(),
        6
    );
    assert_eq!(check(&real).lines, 6);
    assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
    assert!(d.path("real/audit.jsonl.removed-5").exists());
    assert_eq!(d.entries(), ["link.jsonl", "real"]);
    // A new log is not created through a link that leads nowhere.
    let dangling = d.path("dangling.jsonl");
    symlink(d.path("nowhere"), &dangling).unwrap();
    let e = open(&dangling).err().unwrap();
    assert!(
        matches!(&e, LogError::Io { reason, .. } if reason.kind() == std::io::ErrorKind::AlreadyExists),
        "{e:?}"
    );
    assert_eq!(
        e.to_string(),
        format!("{}: a symlink that points to no file", dangling.display())
    );
    assert!(!d.path("nowhere").exists());
}

#[test]
fn a_log_is_not_opened_with_other_keys() {
    let d = Scratch::new();
    let p = file(&d, "audit.jsonl", OPENSSL_LOG);
    let other_ml = sig::SigningKey::from_seed(SignatureAlgorithm::MlDsa87, &[9; 32]).unwrap();
    let mut rng = Counting::default();
    let other_slh = SlhSigningKey::generate(&mut rng);
    assert_eq!(rng.0, 96);
    let same_slh = SlhSigningKey::generate(&mut Seeds::of_openssl_log());
    for (keys, kind) in [
        (
            SigningKeys::new(other_slh, ml_key()),
            FailureKind::WrongSlhDsaKey,
        ),
        (
            SigningKeys::new(same_slh, other_ml),
            FailureKind::WrongMlDsaKey,
        ),
    ] {
        let e = AuditLog::open(&p, std::sync::Arc::new(keys.unwrap()), TS, &mut OsRng);
        let e = e.err().expect("opened");
        let expected = Failure { line: 1, kind };
        assert!(
            matches!(&e, LogError::Damaged { failure, .. } if *failure == expected),
            "{e:?}"
        );
    }
    assert_eq!(read(&p), OPENSSL_LOG);
}

#[test]
fn recovering_a_good_log_changes_nothing_and_a_missing_one_is_not_created() {
    let d = Scratch::new();
    let p = file(&d, "good.jsonl", OPENSSL_LOG);
    let log = recover(&p, TS).unwrap();
    assert_eq!(log.state().lines, LINES);
    assert_eq!(read(&p), OPENSSL_LOG);
    let missing = d.path("missing.jsonl");
    let e = recover(&missing, TS).err().unwrap();
    assert!(
        matches!(&e, LogError::Io { path, reason }
            if *path == missing && reason.kind() == std::io::ErrorKind::NotFound),
        "{e:?}"
    );
    // Nor does a refused open leave a file.
    let e = AuditLog::open(&missing, signing_keys(), "not a time", &mut OsRng);
    assert!(matches!(e.err(), Some(LogError::InvalidTimestamp(_))));
    assert_eq!(d.entries(), ["good.jsonl"]);
}

#[test]
fn there_is_one_writer_and_the_file_is_private() {
    let d = Scratch::new();
    let p = d.path("audit.jsonl");
    let log = open(&p).unwrap();
    assert_eq!(mode(&p), 0o600);
    for second in [open(&p), recover(&p, TS)] {
        let e = second.err().expect("second writer accepted");
        assert!(
            matches!(&e, LogError::Locked { path } if *path == p),
            "{e:?}"
        );
    }
    assert_eq!(check(&p).lines, 1);
    drop(log);
    drop(open(&p).unwrap());
    let e = open(Path::new("/dev/null")).err().unwrap();
    assert!(e.to_string().ends_with("not a regular file"), "{e}");
}

/// A generator that first does something else: `open` asks for the log id after it saw
/// that nothing is at the path and before it writes the first line.
struct Meanwhile<F: FnMut()>(F);

impl<F: FnMut()> RngCore for Meanwhile<F> {
    fn next_u32(&mut self) -> u32 {
        unimplemented!()
    }
    fn next_u64(&mut self) -> u64 {
        unimplemented!()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        (self.0)();
        OsRng.fill_bytes(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl<F: FnMut()> CryptoRng for Meanwhile<F> {}

#[test]
fn a_log_that_another_writer_creates_meanwhile_is_not_started_again() {
    for still_open in [true, false] {
        let d = Scratch::new();
        let p = d.path("audit.jsonl");
        let mut other = None;
        let mut rng = Meanwhile(|| {
            let mut log = open(&p).unwrap();
            log.append(TS, "theirs", &Map::new()).unwrap();
            other = still_open.then_some(log);
        });
        let result = AuditLog::open(&p, signing_keys(), TS, &mut rng);
        if still_open {
            let e = result.err().expect("two writers");
            assert!(
                matches!(&e, LogError::Locked { path } if *path == p),
                "{e:?}"
            );
        } else {
            let mut log = result.unwrap();
            assert_eq!(log.append(TS, "ours", &Map::new()).unwrap(), 3);
        }
        let r = check(&p);
        assert_eq!((r.failure, r.lines), (None, 3 - u64::from(still_open)));
        assert_eq!(d.entries(), ["audit.jsonl"]);
    }
}

/// Every file system here has hard links, so the link is made to fail in another way: the
/// directory goes away after the first line was written.
#[test]
fn a_log_that_cannot_be_linked_to_its_name_says_what_creating_one_needs() {
    let d = Scratch::new();
    let (dir, moved) = (d.path("dir"), d.path("moved"));
    std::fs::create_dir(&dir).unwrap();
    let p = dir.join("audit.jsonl");
    let mut rng = Meanwhile(|| std::fs::rename(&dir, &moved).unwrap());
    let e = AuditLog::open(&p, signing_keys(), TS, &mut rng)
        .err()
        .unwrap();
    assert!(
        matches!(&e, LogError::Io { path, reason }
            if *path == p && reason.kind() == std::io::ErrorKind::NotFound),
        "{e:?}"
    );
    assert_eq!(
        e.to_string(),
        format!(
            "{}: hard link failed: No such file or directory (os error 2); creating an audit log needs a file system with hard links",
            p.display()
        )
    );
    assert!(!moved.join("audit.jsonl").exists());
}
