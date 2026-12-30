//! What needs a process of its own: the lock against another writer, and the umask and
//! the file size limit, which are shared by all the threads of a process. The other
//! process is this test binary again, running only `child`.
#![cfg(unix)]

mod common;

use std::io::{BufRead, BufReader, Read, Write};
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
/// Rounds of the tests of a race that cannot be forced.
const RACES: usize = 300;

fn open(path: &Path) -> Result<AuditLog, LogError> {
    AuditLog::open(path, signing_keys(), TS, &mut OsRng)
}

fn recover(path: &Path) -> Result<AuditLog, LogError> {
    AuditLog::recover(path, signing_keys(), TS, &mut OsRng)
}

fn outcome(result: &Result<AuditLog, LogError>) -> &'static str {
    match result {
        Ok(_) => "open",
        Err(LogError::Locked { .. }) => "locked",
        Err(LogError::Empty { .. }) => "empty",
        Err(_) => "other error",
    }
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
    if role == "race" {
        for n in 0..RACES {
            // Ready for this round once the parent says so.
            std::io::stdin().read_exact(&mut [0]).unwrap();
            let result = open(&dir.join(n.to_string()));
            println!("\n{}", outcome(&result));
            // The log stays open until the parent has its own result.
            std::io::stdin().read_exact(&mut [0]).unwrap();
        }
        return;
    }
    if role == "full disk" {
        // Writes past the first 100 bytes of any file fail with `EFBIG`.
        let limit = libc::rlimit {
            rlim_cur: 100,
            rlim_max: 100,
        };
        unsafe {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
        }
        for _ in 0..2 {
            let e = recover(&dir.join("torn.jsonl")).err().expect("recovered");
            assert!(
                matches!(&e, LogError::Io { path, reason }
                    if path.ends_with("torn.jsonl.removed-5")
                        && reason.raw_os_error() == Some(libc::EFBIG)),
                "{e:?}"
            );
        }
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
    write_private(&p, OPENSSL_LOG);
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
    write_private(&torn, &OPENSSL_LOG[..OPENSSL_LOG.len() - 1]);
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

/// Two processes open the same new path at once. Which one comes first cannot be
/// forced, so this is repeated.
#[test]
fn of_two_processes_that_create_a_log_one_gets_it() {
    let d = Scratch::new();
    let mut child = start("race", &d.0);
    let mut go = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap()).lines();
    signing_keys();
    let mut results = Vec::new();
    for n in 0..RACES {
        let p = d.path(&n.to_string());
        go.write_all(b"g").unwrap();
        let ours = open(&p);
        let theirs = loop {
            let line = out.next().unwrap().unwrap();
            if ["open", "locked", "empty", "other error"].contains(&&line[..]) {
                break line;
            }
        };
        let mut pair = [outcome(&ours).to_owned(), theirs];
        pair.sort();
        drop(ours);
        go.write_all(b"g").unwrap();
        results.push((pair, p));
    }
    assert!(child.wait().unwrap().success());
    let bad: Vec<_> = results
        .iter()
        .filter(|(pair, _)| *pair != ["locked", "open"])
        .map(|(pair, _)| pair)
        .collect();
    assert!(bad.is_empty(), "{} of {RACES}: {bad:?}", bad.len());
    for (_, p) in &results {
        assert_eq!(open(p).unwrap().state().lines, 1);
    }
    assert_eq!(d.entries().len(), RACES, "a temporary file was left");
}

/// `recover` starts an empty file again, so it must not see one that `open` is creating.
#[test]
fn recover_does_not_interfere_with_a_log_being_created() {
    let d = Scratch::new();
    signing_keys();
    let mut bad = Vec::new();
    for n in 0..RACES {
        let p = d.path(&n.to_string());
        let (opened, recovered) = std::thread::scope(|s| {
            let recovering = s.spawn(|| loop {
                match recover(&p) {
                    Err(LogError::Io { reason, .. })
                        if reason.kind() == std::io::ErrorKind::NotFound => {}
                    result => return result,
                }
            });
            // Kept open until the other thread is done.
            let opened = open(&p);
            (outcome(&opened), outcome(&recovering.join().unwrap()))
        });
        let lines = open(&p).map(|log| log.state().lines).ok();
        if (opened, recovered, lines) != ("open", "locked", Some(1)) {
            bad.push((opened, recovered, lines));
        }
    }
    assert!(bad.is_empty(), "{} of {RACES}: {bad:?}", bad.len());
}

/// Whoever reads the file while an empty one is started again sees nothing or both
/// lines, never a good log of one line that says nothing of the restart.
#[test]
fn an_empty_file_gets_both_its_lines_at_once() {
    let d = Scratch::new();
    signing_keys();
    for n in 0..50 {
        let p = d.path(&n.to_string());
        write_private(&p, b"");
        std::thread::scope(|s| {
            let reading = s.spawn(|| loop {
                let bytes = std::fs::read(&p).unwrap();
                if !bytes.is_empty() {
                    return bytes.iter().filter(|b| **b == b'\n').count();
                }
            });
            drop(recover(&p).unwrap());
            assert_eq!(reading.join().unwrap(), 2, "round {n}");
        });
    }
}

/// The log is not changed and no part of a side file stays, however often it is tried.
#[test]
fn a_side_file_that_cannot_be_written_is_removed() {
    let d = Scratch::new();
    let torn = &OPENSSL_LOG[..OPENSSL_LOG.len() - 1];
    write_private(&d.path("torn.jsonl"), torn);
    let child = start("full disk", &d.0).wait_with_output().unwrap();
    assert!(child.status.success(), "{child:?}");
    assert_eq!(d.entries(), ["torn.jsonl"]);
    assert_eq!(std::fs::read(d.path("torn.jsonl")).unwrap(), torn);
}
