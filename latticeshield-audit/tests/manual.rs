//! Not run by default: the check by OpenSSL needs OpenSSL 3.5 or later and Python 3,
//! the timings only mean something with `--release`:
//!
//! ```text
//! cargo test --release -p latticeshield-audit --test manual -- --ignored --nocapture --test-threads=1
//! ```

mod common;

use std::process::Command;
use std::time::Instant;

use common::*;
use latticeshield_audit::keys::{save_verifying_key, SlhSigningKey};
use latticeshield_audit::{verify, AuditLog};
use latticeshield_crypto::keyfile;
use rand_core::OsRng;
use serde_json::{json, Map, Value};

const TS: &str = "2027-02-03T04:05:06Z";

fn event() -> Map<String, Value> {
    let v = json!({"peer": "192.0.2.7:50123", "reason": "authentication failed"});
    v.as_object().unwrap().clone()
}

/// The other direction, OpenSSL signatures verified by this crate, is what every test
/// in `verifier.rs` does.
#[test]
#[ignore = "needs OpenSSL 3.5 or later and Python 3"]
fn openssl_verifies_a_log_of_this_crate() {
    let d = Scratch::new();
    let (log_path, slh, ml) = (d.path("log"), d.path("slh.vk"), d.path("ml.vk"));
    let mut log = AuditLog::open(&log_path, signing_keys(), TS, &mut OsRng).unwrap();
    log.append(TS, "auth_failure", &event()).unwrap();
    log.checkpoint(TS, &mut OsRng).unwrap();
    log.append(TS, "auth_failure", &event()).unwrap();
    log.close(TS, &mut OsRng).unwrap();
    save_verifying_key(&slh, &slh_key().verifying_key()).unwrap();
    // The bytes of the `LSK2` file; saving it is a feature this crate does not use.
    std::fs::write(
        &ml,
        keyfile::encode_verifying_key(&ml_key().verifying_key()),
    )
    .unwrap();
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/audit_log.py");
    let check = || {
        let mut c = Command::new("python3");
        c.args(["-B", script, "check"]).args([&log_path, &slh, &ml]);
        let out = c.output().unwrap();
        (out.status.success(), String::from_utf8(out.stdout).unwrap())
    };
    assert_eq!(check(), (true, "ok 5 2\n".to_owned()));
    // The script does look at the signatures.
    let text = std::fs::read_to_string(&log_path).unwrap();
    let at = text.rfind("\"ml_dsa\":\"").unwrap() + 3000;
    let other = if &text[at..at + 1] == "0" { "1" } else { "0" };
    std::fs::write(&log_path, [&text[..at], other, &text[at + 1..]].concat()).unwrap();
    assert!(!check().0);
}

#[test]
#[ignore = "timings"]
fn timings() {
    let d = Scratch::new();
    let time = |what: &str, start: Instant| println!("{what}: {:?}", start.elapsed());
    let start = Instant::now();
    SlhSigningKey::generate(&mut OsRng);
    time("SLH-DSA key generation", start);
    let path = d.path("log");
    let mut log = AuditLog::open(&path, signing_keys(), TS, &mut OsRng).unwrap();
    let (event, mut checkpoints) = (event(), Vec::new());
    let start = Instant::now();
    for n in 1..=10_000 {
        log.append(TS, "auth_failure", &event).unwrap();
        if n % 1000 == 0 {
            let start = Instant::now();
            log.checkpoint(TS, &mut OsRng).unwrap();
            checkpoints.push(start.elapsed());
        }
    }
    let signing: std::time::Duration = checkpoints.iter().sum();
    println!(
        "10,000 appends, each synced: {:?}",
        start.elapsed() - signing
    );
    println!(
        "one checkpoint, both signatures, verified and synced: {:?}",
        signing / 10
    );
    let bytes = std::fs::read(&path).unwrap();
    let start = Instant::now();
    let r = verify(&bytes[..], &public_keys(), None).unwrap();
    time("verifying 10,000 events and 10 checkpoints", start);
    assert_eq!(
        (r.failure, r.lines, r.checkpoints.len()),
        (None, 10_011, 10)
    );
    let start = Instant::now();
    for _ in 0..100 {
        verify(OPENSSL_LOG, &public_keys(), None).unwrap();
    }
    println!(
        "verifying a log with one checkpoint: {:?}",
        start.elapsed() / 100
    );
}
