//! The writer: appending, refusals, recovery and reopening. Only the first test makes
//! signatures (two); the others start from the log signed by OpenSSL.

mod common;

use std::path::{Path, PathBuf};

use common::*;
use latticeshield_audit::{verify, AuditLog, Failure, FailureKind, LogError, Report, MAX_LINE_LEN};
use rand_core::OsRng;
use serde_json::{json, Map, Value};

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
    verify(&read(path)[..], &public_keys()).unwrap()
}

/// A scratch file with these bytes.
fn file(d: &Scratch, name: &str, bytes: &[u8]) -> PathBuf {
    let p = d.path(name);
    std::fs::write(&p, bytes).unwrap();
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
    let mut log = open(&p).unwrap();
    let r = check(&p);
    assert_eq!((r.failure, r.lines, r.checkpoints), (None, 1, 0));
    assert_eq!(*log.state(), r);
    let first = data(json!({"peer": "192.0.2.7"}));
    assert_eq!(log.append(TS, "auth_failure", &first).unwrap(), 2);
    let before = check(&p);
    let checkpoint = log
        .checkpoint("2027-02-03T04:05:07.5Z", &mut OsRng)
        .unwrap();
    assert_eq!((checkpoint.seq, Some(checkpoint.head)), (3, before.head));
    assert_eq!(log.append(TS, "rotation", &Map::new()).unwrap(), 4);
    let r = check(&p);
    assert_eq!((r.failure, r.last_checkpoint), (None, Some(checkpoint)));
    assert_eq!((r.covered_seq(), r.unsigned_lines()), (Some(2), 1));
    let last = log.close(TS, &mut OsRng).unwrap();
    assert_eq!((last.seq, Some(last.head)), (5, r.head));
    let closed = check(&p);
    assert_eq!(
        (closed.failure, closed.lines, closed.checkpoints),
        (None, 5, 2)
    );
    assert_eq!(closed.last_checkpoint, Some(last));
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
    assert_eq!(open(&p).unwrap().close(TS, &mut OsRng).unwrap(), last);
    assert_eq!(read(&p), bytes);
    let mut log = open(&p).unwrap();
    assert_eq!(log.append(TS, "start", &Map::new()).unwrap(), 6);
    assert_eq!(read(&p)[..bytes.len()], bytes, "old lines untouched");
    let r = check(&p);
    assert_eq!((r.failure, r.lines, r.log_id), (None, 6, closed.log_id));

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

#[test]
fn an_incomplete_last_line_is_removed_only_by_recover() {
    let d = Scratch::new();
    let last_line = OPENSSL_LOG[..OPENSSL_LOG.len() - 1]
        .iter()
        .rposition(|b| *b == b'\n')
        .unwrap()
        + 1;
    let whole = OPENSSL_LOG.len() - last_line - 1;

    for tail in [1, whole / 2, whole] {
        let p = file(&d, "torn.jsonl", &OPENSSL_LOG[..last_line + tail]);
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
        let mut log = recover(&p, TS).unwrap();
        let bytes = read(&p);
        assert_eq!(bytes[..last_line], OPENSSL_LOG[..last_line]);
        let event =
            json!({"seq": 5, "ts": TS, "kind": "recovered", "data": {"removed_bytes": tail}});
        assert_eq!(last_lines(&p, 1), [event]);
        assert_eq!(log.append(TS, "k", &Map::new()).unwrap(), 6);
        let r = check(&p);
        assert_eq!((r.failure, r.lines, r.covered_seq()), (None, 6, Some(3)));
    }
}

#[test]
fn recovering_a_log_torn_in_its_first_line_starts_it_again() {
    let d = Scratch::new();
    let p = file(&d, "torn.jsonl", &OPENSSL_LOG[..100]);
    drop(recover(&p, TS).unwrap());
    let r = check(&p);
    assert_eq!((r.failure, r.lines), (None, 2));
    let lines = last_lines(&p, 2);
    assert_eq!(lines[0]["kind"], "genesis");
    assert_eq!(lines[1]["data"], json!({"removed_bytes": 100}));
    // An empty file is what a crash before the first write leaves.
    let p = file(&d, "empty.jsonl", b"");
    drop(open(&p).unwrap());
    assert_eq!((check(&p).failure, check(&p).lines), (None, 1));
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

#[cfg(unix)]
#[test]
fn there_is_one_writer_and_the_file_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let d = Scratch::new();
    let p = d.path("audit.jsonl");
    let log = open(&p).unwrap();
    let mode = std::fs::metadata(&p).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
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
