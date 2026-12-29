//! Every failure kind of the verifier, each from a good log changed in one way. The
//! good log was made with OpenSSL, so nothing here needs a (slow) SLH-DSA signature.

mod common;

use common::*;
use latticeshield_audit::keys::{decode_verifying_key, VerifyingKeys};
use latticeshield_audit::{
    verify, Checkpoint, ExpectedCheckpoint, Failure, FailureKind, Report, MAX_LINE_LEN,
};
use latticeshield_crypto::sig;
use latticeshield_crypto::suite::SignatureAlgorithm;
use sha2::{Digest, Sha384};
use FailureKind as K;

fn check(log: &[u8]) -> Report {
    verify(log, &public_keys(), None).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha384(parts: &[&[u8]]) -> [u8; 48] {
    Sha384::digest(parts.concat()).into()
}

/// The lines of the OpenSSL log, without newlines.
fn good_lines() -> Vec<String> {
    let text = std::str::from_utf8(OPENSSL_LOG).unwrap();
    text.lines().map(str::to_owned).collect()
}

fn join(lines: &[String]) -> Vec<u8> {
    lines
        .iter()
        .flat_map(|l| [l, "\n"].concat().into_bytes())
        .collect()
}

const LOG_ID: [u8; 16] = [0x55; 16];

/// What an attacker without the signing keys can do: write the right `prev` in every
/// line. `prev` is the last field: `...,"prev":"<96 characters>"}`.
fn chain_again(log_id: &[u8; 16], lines: &mut [String]) {
    let mut head = sha384(&[b"latticeshield-audit-v1", log_id]);
    for line in lines {
        line.replace_range(line.len() - 98..line.len() - 2, &hex(&head));
        head = sha384(&[&head, line.as_bytes()]);
    }
}

fn event(seq: usize, data: &str) -> String {
    let prev = "0".repeat(96);
    format!(
        r#"{{"seq":{seq},"ts":"2027-01-02T03:04:05Z","kind":"k","data":{data},"prev":"{prev}"}}"#
    )
}

/// The log fails at `line` with `kind`; the report describes the lines before it.
#[track_caller]
fn assert_fails(what: &str, log: &[u8], line: u64, kind: FailureKind) {
    let r = check(log);
    assert_eq!(r.failure, Some(Failure { line, kind }), "{what}");
    assert_eq!(r.lines, line - 1, "{what}");
    let checkpoints = usize::from(line > CHECKPOINT_LINE);
    assert_eq!(r.checkpoints.len(), checkpoints, "{what}");
}

/// The good log with `change` applied to line `line` (from 1).
fn changed(line: usize, change: impl FnOnce(&str) -> String) -> Vec<u8> {
    let mut lines = good_lines();
    let new = change(&lines[line - 1]);
    assert_ne!(new, lines[line - 1], "the change must change something");
    lines[line - 1] = new;
    join(&lines)
}

#[test]
fn a_log_signed_by_openssl_verifies() {
    let lines = good_lines();
    let mut heads = vec![sha384(&[b"latticeshield-audit-v1", &LOG_ID])];
    for l in &lines {
        heads.push(sha384(&[heads.last().unwrap(), l.as_bytes()]));
    }
    let r = check(OPENSSL_LOG);
    let expected = Report {
        lines: LINES,
        bytes: OPENSSL_LOG.len() as u64,
        checkpoints: vec![Checkpoint {
            seq: 4,
            head: heads[3],
        }],
        log_id: Some(LOG_ID),
        head: Some(heads[5]),
        failure: None,
    };
    assert_eq!(r, expected);
    assert_eq!((r.covered_seq(), r.unsigned_lines()), (Some(3), 1));
}

#[test]
fn malformed_lines() {
    let line2 = &good_lines()[1];
    let cases: Vec<(&str, String)> = vec![
        ("empty", String::new()),
        ("not JSON", "hello".into()),
        ("cut", line2[..line2.len() - 1].into()),
        ("two values", format!("{line2}{line2}")),
        ("unknown field", line2.replacen('{', r#"{"x":1,"#, 1)),
        ("repeated field", line2.replacen('{', r#"{"seq":2,"#, 1)),
        (
            "missing field",
            line2.replacen(r#""kind":"auth_failure","#, "", 1),
        ),
        ("fractional seq", line2.replacen(":2,", ":2.0,", 1)),
        ("negative seq", line2.replacen(":2,", ":-2,", 1)),
        ("data is not an object", event(2, "[]")),
        (
            "deeply nested data",
            event(2, &format!(r#"{{"a":{}}}"#, "[".repeat(100_000))),
        ),
        ("an array", {
            let zeros = "0".repeat(96);
            format!(r#"[2,"2027-01-02T03:04:05Z","k",{{}},"{zeros}"]"#)
        }),
    ];
    for (what, line) in cases {
        assert_fails(what, &changed(2, |_| line), 2, K::MalformedLine);
    }
    for ts in [
        "",
        "2027-01-02",
        "2027-01-02T03:04:02",
        "2027-01-02T03:04:02+00:00",
        "2027-01-02 03:04:02Z",
        "2027-13-02T03:04:02Z",
        "2027-00-02T03:04:02Z",
        "2027-01-32T03:04:02Z",
        "2027-01-02T24:04:02Z",
        "2027-01-02T03:60:02Z",
        "2027-01-02T03:04:61Z",
        "2027-01-02T03:04:02.Z",
        "2027-01-02T03:04:02.5xZ",
        "2027-01-02T03:04:0éZ",
    ] {
        let log = changed(2, |l| l.replace("2027-01-02T03:04:02Z", ts));
        assert_fails(ts, &log, 2, K::MalformedLine);
    }
    let mut not_utf8 = OPENSSL_LOG.to_vec();
    let at = OPENSSL_LOG.windows(4).position(|w| w == b"oper").unwrap();
    not_utf8[at] = 0xff;
    assert_fails("not UTF-8", &not_utf8, 3, K::MalformedLine);
    // Checkpoint and genesis data have exactly their fields, in lower-case hex of the
    // right length.
    let upper = |field: &str, l: &str| {
        let at = l.find(field).unwrap() + field.len() + 3;
        let end = at + l[at..].find('"').unwrap();
        [&l[..at], &l[at..end].to_uppercase(), &l[end..]].concat()
    };
    for field in ["head", "slh_dsa", "ml_dsa"] {
        assert_fails(field, &changed(4, |l| upper(field, l)), 4, K::MalformedLine);
        let cut = |l: &str| {
            let at = l.find(field).unwrap() + field.len() + 3;
            [&l[..at], &l[at + 2..]].concat()
        };
        assert_fails(field, &changed(4, cut), 4, K::MalformedLine);
    }
    let twice = |l: &str| l.replacen(r#""data":{"#, r#""data":{"head":"","#, 1);
    assert_fails("two heads", &changed(4, twice), 4, K::MalformedLine);
    let extra = |l: &str| l.replacen(r#""data":{"#, r#""data":{"x":"","#, 1);
    assert_fails("extra", &changed(4, extra), 4, K::MalformedLine);
    assert_fails("extra", &changed(1, extra), 1, K::MalformedLine);
    let odd_id = |l: &str| l.replacen("\"5555", "\"555", 1);
    assert_fails("log id", &changed(1, odd_id), 1, K::MalformedLine);
}

#[test]
fn removed_repeated_and_reordered_lines() {
    let edit = |f: &dyn Fn(&mut Vec<String>)| {
        let mut lines = good_lines();
        f(&mut lines);
        join(&lines)
    };
    let seq = |expected, found| K::Sequence { expected, found };
    let removed = edit(&|l| drop(l.remove(1)));
    assert_fails("line 2 removed", &removed, 2, seq(2, 3));
    let repeated = edit(&|l| l.insert(2, l[1].clone()));
    assert_fails("line 2 repeated", &repeated, 3, seq(3, 2));
    let swapped = edit(&|l| l.swap(1, 2));
    assert_fails("lines 2 and 3 swapped", &swapped, 2, seq(2, 3));
    let no_checkpoint = edit(&|l| drop(l.remove(3)));
    let r = check(&no_checkpoint);
    let (line, kind) = (4, seq(4, 5));
    assert_eq!(r.failure, Some(Failure { line, kind }));
    assert_eq!((r.lines, r.checkpoints.len()), (3, 0));
    // An inserted line that carries the right sequence number.
    let inserted = edit(&|l| {
        l.truncate(4);
        l.push(event(5, "{}"));
    });
    assert_fails("inserted line", &inserted, 5, K::WrongPrev);
}

#[test]
fn a_changed_line_breaks_the_next_one() {
    let log = changed(2, |l| l.replace("192.0.2.7", "192.0.2.9"));
    assert_fails("event changed", &log, 3, K::WrongPrev);
    let log = changed(3, |l| {
        let at = l.len() - 3;
        let other = if &l[at..at + 1] == "0" { "1" } else { "0" };
        [&l[..at], other, "\"}"].concat()
    });
    assert_fails("prev changed", &log, 3, K::WrongPrev);
    // Not even the white space of a line can change.
    let log = changed(2, |l| l.replacen(',', ", ", 1));
    assert_fails("space added", &log, 3, K::WrongPrev);
    let log = changed(4, |l| l.replace("03:04:04Z", "03:04:05Z"));
    assert_fails("checkpoint time changed", &log, 5, K::WrongPrev);
}

#[test]
fn history_rewritten_and_chained_again_fails_at_the_checkpoint() {
    let mut lines = good_lines();
    lines[1] = lines[1].replace("192.0.2.7", "192.0.2.9");
    chain_again(&LOG_ID, &mut lines);
    assert_fails("signed head kept", &join(&lines), 4, K::ChainMismatch);
    let mut head = sha384(&[b"latticeshield-audit-v1", &LOG_ID]);
    for l in &lines[..3] {
        head = sha384(&[&head, l.as_bytes()]);
    }
    let at = lines[3].find("\"head\":\"").unwrap() + 8;
    lines[3].replace_range(at..at + 96, &hex(&head));
    chain_again(&LOG_ID, &mut lines);
    assert_fails("head replaced", &join(&lines), 4, K::BadSlhDsaSignature);
}

#[test]
fn both_signatures_must_be_valid() {
    let flip = |field: &str, l: &str| {
        let at = l.find(field).unwrap() + field.len() + 3 + 2000;
        let other = if &l[at..at + 1] == "0" { "1" } else { "0" };
        [&l[..at], other, &l[at + 1..]].concat()
    };
    let log = changed(4, |l| flip("\"slh_dsa", l));
    assert_fails("SLH-DSA", &log, 4, K::BadSlhDsaSignature);
    let log = changed(4, |l| flip("\"ml_dsa", l));
    assert_fails("ML-DSA", &log, 4, K::BadMlDsaSignature);
}

#[test]
fn a_log_made_with_other_keys_is_refused_at_its_first_line() {
    let good = public_keys();
    let other_slh = [&b"LSA1\x02\x01"[..], &[7; 64]].concat();
    let other_slh = decode_verifying_key(&other_slh).unwrap();
    let other_ml = sig::SigningKey::from_seed(SignatureAlgorithm::MlDsa87, &[9; 32]).unwrap();
    let (slh, ml) = (slh_key().verifying_key(), ml_key().verifying_key());
    for (keys, kind) in [
        (VerifyingKeys::new(other_slh, ml), K::WrongSlhDsaKey),
        (
            VerifyingKeys::new(slh, other_ml.verifying_key()),
            K::WrongMlDsaKey,
        ),
    ] {
        let keys = keys.unwrap();
        assert_ne!(keys, good);
        let r = verify(OPENSSL_LOG, &keys, None).unwrap();
        assert_eq!(r.failure, Some(Failure { line: 1, kind }));
        assert_eq!((r.lines, r.checkpoints.len(), r.head), (0, 0, None));
    }
}

#[test]
fn the_genesis_line_is_the_first_and_only_one() {
    assert_fails("empty file", b"", 1, K::MissingGenesis);
    assert_fails(
        "no genesis",
        &join(&good_lines()[1..]),
        1,
        K::MissingGenesis,
    );
    let mut lines = good_lines();
    lines.push(lines[0].replacen("\"seq\":1", "\"seq\":6", 1));
    chain_again(&LOG_ID, &mut lines);
    assert_fails("second genesis", &join(&lines), 6, K::RepeatedGenesis);
    // Another log id with the old `prev`, and a genesis that does not start at 1.
    let log = changed(1, |l| l.replacen("\"55", "\"56", 1));
    assert_fails("log id changed", &log, 1, K::WrongPrev);
    let log = changed(1, |l| l.replacen("\"seq\":1", "\"seq\":2", 1));
    let kind = K::Sequence {
        expected: 1,
        found: 2,
    };
    assert_fails("genesis with seq 2", &log, 1, kind);
}

#[test]
fn a_log_cut_at_a_line_boundary_is_a_shorter_log_and_elsewhere_incomplete() {
    let lines = good_lines();
    for n in 1..=lines.len() {
        let log = join(&lines[..n]);
        let r = check(&log);
        assert_eq!(r.failure, None, "{n} lines");
        assert_eq!((r.lines, r.bytes), (n as u64, log.len() as u64));
        let covered = (n >= 4).then_some(3);
        assert_eq!(r.covered_seq(), covered, "{n} lines");
        assert_eq!(r.checkpoints.len(), usize::from(n >= 4));
        assert_eq!(r.unsigned_lines(), [1, 2, 3, 0, 1][n - 1]);
        for bytes in [1, lines[n - 1].len() / 2, lines[n - 1].len()] {
            let cut = [&join(&lines[..n - 1]), &lines[n - 1].as_bytes()[..bytes]].concat();
            assert_fails("cut", &cut, n as u64, K::IncompleteTail { bytes });
        }
    }
}

/// Another log with the same keys: the genesis of the good one with another id.
fn other_log(extra: &[String]) -> Vec<String> {
    let mut lines = good_lines()[..1].to_vec();
    lines[0] = lines[0].replace(&"55".repeat(16), &"66".repeat(16));
    lines.extend_from_slice(extra);
    chain_again(&[0x66; 16], &mut lines);
    lines
}

#[test]
fn lines_and_checkpoints_of_another_log_with_the_same_keys_are_refused() {
    let good = good_lines();
    let other = other_log(&good[1..]);
    // The other log is a good one up to the checkpoint it copied.
    let r = check(&join(&other[..3]));
    assert_eq!((r.failure, r.lines, r.log_id), (None, 3, Some([0x66; 16])));
    for at in 1..3 {
        let spliced = [&good[..at], &other[at..]].concat();
        assert_fails("spliced", &join(&spliced), at as u64 + 1, K::WrongPrev);
    }
    // The checkpoint, copied to the same position and chained, names another head; with
    // the head corrected the signatures do not cover it.
    assert_fails("copied checkpoint", &join(&other), 4, K::ChainMismatch);
    let mut head = sha384(&[b"latticeshield-audit-v1", &[0x66; 16]]);
    for l in &other[..3] {
        head = sha384(&[&head, l.as_bytes()]);
    }
    let old = &good[3][good[3].len() - 98..good[3].len() - 2];
    let checkpoint = good[3].replace(old, &hex(&head));
    let log = join(&[&other[..3], &[checkpoint]].concat());
    assert_fails("head corrected", &log, 4, K::BadSlhDsaSignature);
}

#[test]
fn the_chain_is_over_the_bytes_written_not_over_a_new_serialization() {
    let mut lines = good_lines();
    lines.push(event(6, r#"{ "z" : 1.50e1 , "a":"\u00f1\/" }"#));
    lines.push(event(7, "{}").replace("05Z", "60.123456789Z"));
    chain_again(&LOG_ID, &mut lines[..]);
    let r = check(&join(&lines));
    assert_eq!((r.failure, r.lines, r.unsigned_lines()), (None, 7, 3));
}

#[test]
fn the_longest_line_is_accepted_and_one_byte_more_is_not() {
    let empty = event(6, r#"{"p":""}"#).len();
    let with_len = |len: usize| {
        let mut lines = good_lines();
        let pad = "x".repeat(len - empty);
        lines.push(event(6, &format!(r#"{{"p":"{pad}"}}"#)));
        assert_eq!(lines[5].len(), len);
        chain_again(&LOG_ID, &mut lines);
        join(&lines)
    };
    assert_eq!(MAX_LINE_LEN, 131_072);
    let r = check(&with_len(MAX_LINE_LEN));
    assert_eq!((r.failure, r.lines), (None, 6));
    let long = with_len(MAX_LINE_LEN + 1);
    assert_fails("too long", &long, 6, K::LineTooLong);
    let no_newline = &long[..long.len() - 1];
    assert_fails("too long", no_newline, 6, K::LineTooLong);
    let bytes = MAX_LINE_LEN;
    let kind = K::IncompleteTail { bytes };
    assert_fails("longest", &long[..long.len() - 2], 6, kind);
}

/// Flips byte `at` with each mask: the failure is at the line of that byte or at the
/// next one. Only a change to the last line can pass, and then the head differs.
fn flip_byte(at: usize, good: &Report, keys: &VerifyingKeys) {
    let line = 1 + OPENSSL_LOG[..at].iter().filter(|b| **b == b'\n').count() as u64;
    for mask in [0x01, 0x20, 0x80] {
        let mut log = OPENSSL_LOG.to_vec();
        log[at] ^= mask;
        let r = verify(&log[..], keys, None).unwrap();
        match r.failure {
            Some(f) => assert!(
                f.line == line || f.line == line + 1,
                "byte {at} of line {line} ^ {mask:#x}: {f:?}"
            ),
            None => {
                assert_eq!((line, r.lines), (LINES, LINES), "byte {at} ^ {mask:#x}");
                assert_ne!(r.head, good.head, "byte {at} ^ {mask:#x}");
            }
        }
    }
}

/// The two signatures are 97 % of the log: there, one byte in 499. The next test, not
/// run by default, flips all of them.
#[test]
fn no_flipped_byte_goes_unnoticed() {
    let (good, keys) = (check(OPENSSL_LOG), public_keys());
    assert_eq!(good.failure, None);
    let text = std::str::from_utf8(OPENSSL_LOG).unwrap();
    let slh = text.find("\"slh_dsa\":\"").unwrap() + 11;
    let ml = text.find("\"ml_dsa\":\"").unwrap() + 10;
    let in_signature =
        |at| (slh..slh + 2 * 29_792).contains(&at) || (ml..ml + 2 * 4627).contains(&at);
    for at in (0..OPENSSL_LOG.len()).filter(|at| !in_signature(*at) || at % 499 == 0) {
        flip_byte(at, &good, &keys);
    }
}

#[test]
#[ignore = "exhaustive: every byte of the signatures too; run it with --release"]
fn no_flipped_byte_goes_unnoticed_exhaustive() {
    let (good, keys) = (check(OPENSSL_LOG), public_keys());
    assert_eq!(good.failure, None);
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    std::thread::scope(|s| {
        for t in 0..threads {
            let (good, keys) = (&good, &keys);
            s.spawn(move || {
                for at in (t..OPENSSL_LOG.len()).step_by(threads) {
                    flip_byte(at, good, keys);
                }
            });
        }
    });
}

#[test]
fn the_report_says_what_it_cannot_see() {
    let text = check(OPENSSL_LOG).to_string();
    let limit = "A log cut right after a checkpoint, or replaced by an older copy, cannot be \
                 told from a shorter one by the file alone: compare the last checkpoint \
                 (sequence and head) with a copy witnessed outside this host.";
    for part in [
        "5 lines, 1 checkpoint(s)",
        "no failure",
        "lines 1 to 3 are covered by the checkpoint at line 4, head 498caaaa",
        "1 line(s) after it are chained but not signed",
        limit,
    ] {
        assert!(text.contains(part), "{part:?} not in: {text}");
    }
    let text = check(&OPENSSL_LOG[..1000]).to_string();
    for part in [
        "FAILED at line 4: incomplete last line of",
        "no checkpoint: nothing is signed",
        limit,
    ] {
        assert!(text.contains(part), "{part:?} not in: {text}");
    }
}

/// The line a recovery writes, as line 6 of the good log.
fn with_recovered(data: &str) -> Vec<u8> {
    let mut lines = good_lines();
    lines.push(event(6, data).replace("\"kind\":\"k\"", "\"kind\":\"recovered\""));
    chain_again(&LOG_ID, &mut lines);
    join(&lines)
}

#[test]
fn a_recovered_line_has_exactly_its_fields() {
    let sha = "ab".repeat(48);
    let good =
        format!(r#"{{"removed_bytes":7,"removed_sha384":"{sha}","saved_as":"log.removed-6"}}"#);
    let empty = format!(r#"{{"removed_bytes":0,"removed_sha384":"{sha}","saved_as":null}}"#);
    for data in [&good, &empty] {
        let r = check(&with_recovered(data));
        assert_eq!((r.failure, r.lines), (None, 6), "{data}");
    }
    for (what, data) in [
        ("no fields", "{}".into()),
        ("unknown field", good.replacen('{', r#"{"x":1,"#, 1)),
        (
            "repeated field",
            good.replacen('{', r#"{"removed_bytes":7,"#, 1),
        ),
        ("no length", good.replacen(r#""removed_bytes":7,"#, "", 1)),
        (
            "no hash",
            good.replacen(&format!(r#""removed_sha384":"{sha}","#), "", 1),
        ),
        (
            "no file name",
            good.replacen(r#","saved_as":"log.removed-6""#, "", 1),
        ),
        (
            "no file name, no bytes",
            empty.replacen(r#","saved_as":null"#, "", 1),
        ),
        ("negative length", good.replacen(":7", ":-7", 1)),
        ("short hash", good.replacen("\"abab", "\"ab", 1)),
        ("upper-case hash", good.replacen("\"ab", "\"AB", 1)),
        ("bytes that were not saved", empty.replacen(":0", ":7", 1)),
        ("a file for no bytes", good.replacen(":7", ":0", 1)),
    ] {
        assert_fails(what, &with_recovered(&data), 6, K::MalformedLine);
    }
}

#[test]
fn an_expected_checkpoint_must_be_in_the_log() {
    let good = check(OPENSSL_LOG);
    let expected = ExpectedCheckpoint {
        log_id: LOG_ID,
        checkpoint: good.checkpoints[0],
    };
    let at = |seq| ExpectedCheckpoint {
        checkpoint: Checkpoint {
            seq,
            ..expected.checkpoint
        },
        ..expected
    };
    let check = |log: &[u8], e: &ExpectedCheckpoint| verify(log, &public_keys(), Some(e)).unwrap();
    assert_eq!(check(OPENSSL_LOG, &expected), good, "present");
    let lines = good_lines();
    let fails = |what: &str, log: &[u8], e: &ExpectedCheckpoint, line, kind| {
        let r = check(log, e);
        assert_eq!(r.failure, Some(Failure { line, kind }), "{what}");
        assert_eq!(r.lines, line - 1, "{what}");
        assert_eq!(r.checkpoints.len(), usize::from(line > 4), "{what}");
    };
    let missing = |seq| K::ExpectedCheckpointMissing { seq };
    // Cut before the checkpoint; cut after an earlier one than the witnessed.
    fails("cut", &join(&lines[..3]), &expected, 4, missing(4));
    fails("cut later", OPENSSL_LOG, &at(9), 6, missing(9));
    fails("not a checkpoint", OPENSSL_LOG, &at(3), 3, missing(3));
    fails("not a checkpoint", OPENSSL_LOG, &at(5), 5, missing(5));
    fails("no such line", OPENSSL_LOG, &at(0), 6, missing(0));
    // Valid signatures over another past: what a stolen key can make.
    let mut other_head = expected;
    other_head.checkpoint.head[47] ^= 1;
    fails(
        "head",
        OPENSSL_LOG,
        &other_head,
        4,
        K::UnexpectedCheckpointHead,
    );
    // Another log with the same keys.
    let mut other_id = expected;
    other_id.log_id[0] ^= 1;
    fails("log id", OPENSSL_LOG, &other_id, 1, K::UnexpectedLogId);
    // A damaged line is reported as such, not as a difference with the expectation.
    let log = changed(2, |l| l.replace("192.0.2.7", "192.0.2.9"));
    fails("damaged", &log, &expected, 3, K::WrongPrev);
}

/// Pins the limits OVERVIEW.md states.
#[test]
fn what_passes_with_another_head() {
    let good = check(OPENSSL_LOG);
    let mut lines = good_lines()[..4].to_vec();
    lines[3].push(' ');
    let r = check(&join(&lines));
    assert_eq!((r.failure, r.covered_seq()), (None, Some(3)));
    assert_ne!(r.head, check(&join(&good_lines()[..4])).head);
    // A final checkpoint renamed to an ordinary event: fewer covered lines.
    lines[3] = good_lines()[3].replace("\"checkpoint\"", "\"checkpoinx\"");
    let r = check(&join(&lines));
    assert_eq!((r.failure, r.lines, r.covered_seq()), (None, 4, None));
    // Repeated keys inside the data of an event.
    let mut lines = good_lines();
    lines.push(event(6, r#"{"a":1,"a":2}"#));
    chain_again(&LOG_ID, &mut lines);
    let r = check(&join(&lines));
    assert_eq!((r.failure, r.lines), (None, 6));
    assert_eq!(r.checkpoints, good.checkpoints);
}
