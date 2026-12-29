//! What needs a process of its own: the lock against another writer, and the umask,
//! which is shared by all the threads of a process. The other process is this test
//! binary again, running only `child`.
#![cfg(unix)]

mod common;

use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use common::*;
use latticeshield_audit::keys::{save_signing_key, save_verifying_key};
use latticeshield_audit::{AuditLog, LogError};
use rand_core::OsRng;

const TS: &str = "2027-02-03T04:05:06Z";
const ROLE: &str = "LS_AUDIT_TEST_ROLE";
const DIR: &str = "LS_AUDIT_TEST_DIR";

fn open(path: &Path) -> Result<AuditLog, LogError> {
    AuditLog::open(path, signing_keys(), TS, &mut OsRng)
}

fn recover(path: &Path) -> Result<AuditLog, LogError> {
    AuditLog::recover(path, signing_keys(), TS, &mut OsRng)
}

/// Not a test: what the other process does.
#[test]
#[ignore = "run by the other tests of this file"]
fn child() {
    let (Ok(role), Some(dir)) = (std::env::var(ROLE), std::env::var_os(DIR)) else {
        return;
    };
    let dir = Path::new(&dir);
    if role == "hold" {
        let _log = open(&dir.join("audit.jsonl")).unwrap();
        println!("\nlocked");
        // Until the parent kills this process or goes away.
        let _ = std::io::stdin().read(&mut [0]);
        return;
    }
    unsafe { libc::umask(0) };
    save_signing_key(&dir.join("id.sk"), slh_key()).unwrap();
    save_verifying_key(&dir.join("id.vk"), &slh_key().verifying_key()).unwrap();
    drop(open(&dir.join("new.jsonl")).unwrap());
    drop(recover(&dir.join("torn.jsonl")).unwrap());
}

fn start(role: &str, dir: &Path) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args(["child", "--exact", "--ignored", "--nocapture"])
        .env(ROLE, role)
        .env(DIR, dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
}

#[test]
fn another_process_is_locked_out_until_the_writer_dies() {
    let d = Scratch::new();
    let p = d.path("audit.jsonl");
    std::fs::write(&p, OPENSSL_LOG).unwrap();
    let mut child = start("hold", &d.0);
    let out = BufReader::new(child.stdout.take().unwrap());
    let locked = out.lines().any(|l| l.unwrap() == "locked");
    let while_held = [open(&p).err(), recover(&p).err()];
    // Killed, not closed: the lock must not outlive the process.
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(locked, "the other process did not open the log");
    for e in while_held {
        assert!(
            matches!(&e, Some(LogError::Locked { path }) if *path == p),
            "{e:?}"
        );
    }
    assert_eq!(open(&p).unwrap().state().lines, LINES);
    assert_eq!(std::fs::read(&p).unwrap(), OPENSSL_LOG);
}

#[test]
fn files_are_private_under_a_permissive_umask() {
    let d = Scratch::new();
    let torn = d.path("torn.jsonl");
    std::fs::write(&torn, &OPENSSL_LOG[..OPENSSL_LOG.len() - 1]).unwrap();
    assert!(start("umask", &d.0)
        .wait_with_output()
        .unwrap()
        .status
        .success());
    let mode = |name: &str| {
        let meta = std::fs::metadata(d.path(name)).unwrap();
        meta.permissions().mode() & 0o777
    };
    assert_eq!(mode("id.sk"), 0o600);
    assert_eq!(mode("id.vk"), 0o644);
    assert_eq!(mode("new.jsonl"), 0o600);
    assert_eq!(mode("torn.jsonl.removed-5"), 0o600);
}
