//! Protocol v2 key files on disk (T4.3a, L54 decision 6).
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use latticeshield_crypto::keyfile::{
    encode_signing_key, encode_verifying_key, load_signing_key, load_verifying_key,
    save_signing_key, save_verifying_key, KeyFileError, KeyFileIoError, KeyKind,
};
use latticeshield_crypto::sig::SigningKey;
use latticeshield_crypto::suite::SignatureAlgorithm;

const ALGS: [SignatureAlgorithm; 2] = [SignatureAlgorithm::MlDsa65, SignatureAlgorithm::MlDsa87];

/// Fresh scratch directory under the system temp dir, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("ls-keyfile-io-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn path(&self, f: &str) -> PathBuf {
        self.0.join(f)
    }
    fn entries(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// umask is process-wide: every test that creates files holds this lock.
fn lock() -> std::sync::MutexGuard<'static, ()> {
    static FS: std::sync::Mutex<()> = std::sync::Mutex::new(());
    FS.lock().unwrap_or_else(|e| e.into_inner())
}

fn mode(p: &Path) -> u32 {
    fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn key(alg: SignatureAlgorithm, tag: u8) -> SigningKey {
    SigningKey::from_seed(alg, &[tag; 32]).unwrap()
}

fn sk_err(r: Result<SigningKey, KeyFileIoError>) -> KeyFileIoError {
    match r {
        Err(e) => e,
        Ok(_) => panic!("signing key loaded"),
    }
}

fn format_err(e: KeyFileIoError) -> KeyFileError {
    match e {
        KeyFileIoError::Format { reason, .. } => reason,
        o => panic!("expected a format error, got {o:?}"),
    }
}

#[test]
fn save_then_load_round_trips_with_mode_0600_for_signing_keys() {
    let _g = lock();
    let d = Scratch::new("roundtrip");
    for alg in ALGS {
        let sk = key(alg, 3);
        let (sp, vp) = (
            d.path(&format!("{alg:?}.sk")),
            d.path(&format!("{alg:?}.vk")),
        );
        save_signing_key(&sp, &sk).unwrap();
        save_verifying_key(&vp, &sk.verifying_key()).unwrap();
        assert_eq!(mode(&sp), 0o600, "{alg:?}");
        assert_eq!(fs::read(&sp).unwrap(), *encode_signing_key(&sk));
        assert_eq!(
            fs::read(&vp).unwrap(),
            encode_verifying_key(&sk.verifying_key())
        );
        let loaded = load_signing_key(&sp).unwrap();
        assert_eq!(loaded.algorithm(), alg);
        assert_eq!(loaded.seed(), sk.seed());
        assert_eq!(load_verifying_key(&vp).unwrap(), sk.verifying_key());
    }
    assert_eq!(
        d.entries(),
        ["MlDsa65.sk", "MlDsa65.vk", "MlDsa87.sk", "MlDsa87.vk"],
        "no temporary file left"
    );
}

#[test]
fn saving_replaces_an_existing_file_atomically() {
    let _g = lock();
    let d = Scratch::new("replace");
    let p = d.path("id.sk");
    save_signing_key(&p, &key(ALGS[0], 1)).unwrap();
    save_signing_key(&p, &key(ALGS[1], 2)).unwrap();
    assert_eq!(load_signing_key(&p).unwrap().seed(), [2u8; 32]);
    assert_eq!(mode(&p), 0o600);
    assert_eq!(d.entries(), ["id.sk"]);
}

#[test]
fn signing_key_readable_by_group_or_others_is_refused() {
    let _g = lock();
    let d = Scratch::new("perms");
    let p = d.path("id.sk");
    save_signing_key(&p, &key(ALGS[1], 4)).unwrap();
    for m in [0o644, 0o640, 0o604, 0o660, 0o620, 0o602, 0o606, 0o666] {
        fs::set_permissions(&p, fs::Permissions::from_mode(m)).unwrap();
        let e = sk_err(load_signing_key(&p));
        assert!(
            matches!(&e, KeyFileIoError::InsecurePermissions { path, mode } if path == &p && *mode == m),
            "{m:o}: {e:?}"
        );
        let msg = e.to_string();
        assert!(msg.contains(p.to_str().unwrap()), "{msg}");
    }
    fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap();
    assert!(load_signing_key(&p).is_ok(), "owner-only read is fine");
}

#[test]
fn a_key_file_of_the_other_kind_is_refused() {
    let _g = lock();
    let d = Scratch::new("kind");
    let sk = key(ALGS[0], 5);
    let (sp, vp) = (d.path("a.sk"), d.path("a.vk"));
    save_signing_key(&sp, &sk).unwrap();
    save_verifying_key(&vp, &sk.verifying_key()).unwrap();
    fs::set_permissions(&vp, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        format_err(sk_err(load_signing_key(&vp))),
        KeyFileError::WrongKind {
            expected: KeyKind::Signing,
            found: KeyKind::Verifying
        }
    );
    assert_eq!(
        format_err(load_verifying_key(&sp).unwrap_err()),
        KeyFileError::WrongKind {
            expected: KeyKind::Verifying,
            found: KeyKind::Signing
        }
    );
}

#[test]
fn missing_directory_empty_and_truncated_files_give_typed_errors() {
    let _g = lock();
    let d = Scratch::new("bad");
    let missing = d.path("missing.sk");
    for e in [
        sk_err(load_signing_key(&missing)),
        load_verifying_key(&missing).unwrap_err(),
    ] {
        assert!(
            matches!(&e, KeyFileIoError::Io { path, reason } if path == &missing && reason.kind() == std::io::ErrorKind::NotFound),
            "{e:?}"
        );
    }
    let dir = d.path("dir.sk");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    for e in [
        sk_err(load_signing_key(&dir)),
        load_verifying_key(&dir).unwrap_err(),
    ] {
        assert!(
            matches!(&e, KeyFileIoError::Io { path, .. } if path == &dir),
            "{e:?}"
        );
    }
    let write = |name: &str, bytes: &[u8]| {
        let p = d.path(name);
        fs::write(&p, bytes).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        p
    };
    let empty = write("empty.sk", &[]);
    assert_eq!(
        format_err(sk_err(load_signing_key(&empty))),
        KeyFileError::Truncated
    );
    assert_eq!(
        format_err(load_verifying_key(&empty).unwrap_err()),
        KeyFileError::Truncated
    );
    let sk = key(ALGS[1], 6);
    let full = encode_signing_key(&sk);
    let short = write("short.sk", &full[..full.len() - 1]);
    assert_eq!(
        format_err(sk_err(load_signing_key(&short))),
        KeyFileError::WrongLength {
            expected: 32,
            actual: 31
        }
    );
    let vk = encode_verifying_key(&sk.verifying_key());
    let short = write("short.vk", &vk[..vk.len() - 1]);
    assert!(matches!(
        format_err(load_verifying_key(&short).unwrap_err()),
        KeyFileError::WrongLength { .. }
    ));
    let header_only = write("header.sk", &full[..3]);
    assert_eq!(
        format_err(sk_err(load_signing_key(&header_only))),
        KeyFileError::Truncated
    );
    let long = write("long.vk", &[vk.as_slice(), &[0u8; 4096]].concat());
    assert!(matches!(
        format_err(load_verifying_key(&long).unwrap_err()),
        KeyFileError::WrongLength { .. }
    ));
}

#[test]
fn a_failed_write_leaves_the_existing_file_and_no_temporary_file() {
    let _g = lock();
    let d = Scratch::new("readonly");
    let (sp, vp) = (d.path("id.sk"), d.path("id.vk"));
    let old = key(ALGS[0], 7);
    save_signing_key(&sp, &old).unwrap();
    save_verifying_key(&vp, &old.verifying_key()).unwrap();
    fs::set_permissions(&d.0, fs::Permissions::from_mode(0o500)).unwrap();
    let new = key(ALGS[0], 8);
    let e = save_signing_key(&sp, &new).unwrap_err();
    assert!(
        matches!(&e, KeyFileIoError::Io { path, .. } if path == &sp),
        "{e:?}"
    );
    assert!(e.to_string().contains(sp.to_str().unwrap()));
    let e = save_verifying_key(&vp, &new.verifying_key()).unwrap_err();
    assert!(
        matches!(&e, KeyFileIoError::Io { path, .. } if path == &vp),
        "{e:?}"
    );
    fs::set_permissions(&d.0, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(load_signing_key(&sp).unwrap().seed(), old.seed());
    assert_eq!(load_verifying_key(&vp).unwrap(), old.verifying_key());
    assert_eq!(d.entries(), ["id.sk", "id.vk"]);
}

fn not_regular(e: &KeyFileIoError, p: &Path) -> bool {
    matches!(e, KeyFileIoError::Io { path, reason }
        if path == p && reason.kind() == std::io::ErrorKind::InvalidInput)
}

/// Runs `f` in a thread; fails the test if it has not returned within 2 s.
fn within_two_seconds<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(std::time::Duration::from_secs(2))
        .expect("load blocked")
}

#[test]
fn a_fifo_or_socket_at_the_path_is_not_a_regular_file_and_never_blocks() {
    let _g = lock();
    let d = Scratch::new("special");
    let fifo = d.path("fifo.sk");
    let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let sock = d.path("sock.sk");
    let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)).unwrap();
    for p in [fifo, sock] {
        let q = p.clone();
        let (e1, e2) =
            within_two_seconds(move || (load_signing_key(&q).err(), load_verifying_key(&q).err()));
        assert!(not_regular(e1.as_ref().unwrap(), &p), "{e1:?}");
        assert!(not_regular(e2.as_ref().unwrap(), &p), "{e2:?}");
    }
    let dev = Path::new("/dev/null");
    assert!(not_regular(&load_verifying_key(dev).unwrap_err(), dev));
}

#[test]
fn saving_over_a_symlink_replaces_the_link_and_leaves_its_target() {
    let _g = lock();
    let d = Scratch::new("symlink");
    let (target, link) = (d.path("target.sk"), d.path("link.sk"));
    fs::write(&target, b"untouched").unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();
    save_signing_key(&link, &key(ALGS[0], 9)).unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"untouched");
    assert!(fs::symlink_metadata(&link).unwrap().file_type().is_file());
    assert_eq!(load_signing_key(&link).unwrap().seed(), [9u8; 32]);
    assert_eq!(d.entries(), ["link.sk", "target.sk"]);
}

#[test]
fn saving_onto_a_directory_fails_and_leaves_no_temporary_file() {
    let _g = lock();
    let d = Scratch::new("ontodir");
    let dir = d.path("id.sk");
    fs::create_dir(&dir).unwrap();
    let e = save_signing_key(&dir, &key(ALGS[0], 1)).unwrap_err();
    assert!(
        matches!(&e, KeyFileIoError::Io { path, .. } if path == &dir),
        "{e:?}"
    );
    assert!(fs::metadata(&dir).unwrap().is_dir());
    assert_eq!(d.entries(), ["id.sk"]);
}

#[test]
fn signing_keys_are_0600_even_under_umask_000() {
    let _g = lock();
    let d = Scratch::new("umask");
    let (sp, vp) = (d.path("u.sk"), d.path("u.vk"));
    let old = unsafe { libc::umask(0) };
    let r = (
        save_signing_key(&sp, &key(ALGS[1], 1)),
        save_verifying_key(&vp, &key(ALGS[1], 1).verifying_key()),
    );
    unsafe { libc::umask(old) };
    r.0.unwrap();
    r.1.unwrap();
    assert_eq!(mode(&sp), 0o600);
    assert_eq!(mode(&vp), 0o644);
}

#[test]
fn oversized_files_are_length_errors_and_errors_never_show_the_content() {
    let _g = lock();
    let d = Scratch::new("oversized");
    let sk = SigningKey::from_seed(ALGS[0], &[0x41; 32]).unwrap();
    let full = encode_signing_key(&sk);
    let p = d.path("big.sk");
    fs::write(&p, [full.as_slice(), &[0x41; 64]].concat()).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    let e = sk_err(load_signing_key(&p));
    assert!(matches!(
        &e,
        KeyFileIoError::Format {
            reason: KeyFileError::WrongLength { expected: 32, .. },
            ..
        }
    ));
    let mut texts = vec![e.to_string(), format!("{e:?}")];
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    let e = sk_err(load_signing_key(&p));
    texts.extend([e.to_string(), format!("{e:?}")]);
    let short = d.path("short.sk");
    fs::write(&short, &full[..20]).unwrap();
    fs::set_permissions(&short, fs::Permissions::from_mode(0o600)).unwrap();
    let e = sk_err(load_signing_key(&short));
    texts.extend([e.to_string(), format!("{e:?}")]);
    for t in texts {
        assert!(
            !t.contains("AAAA") && !t.contains("4141") && !t.contains("65, 65"),
            "{t}"
        );
    }
}

/// The chain as `anyhow` renders it: `{:#}` joins every cause with ": ", `{:?}`
/// adds a "Caused by:" section per inner source.
fn anyhow_renderings(e: &(dyn std::error::Error + 'static)) -> [String; 2] {
    let mut alt = e.to_string();
    let mut dbg = e.to_string();
    let mut cur = e.source();
    if cur.is_some() {
        dbg.push_str("\n\nCaused by:");
    }
    while let Some(s) = cur {
        alt.push_str(&format!(": {s}"));
        dbg.push_str(&format!("\n    {s}"));
        cur = s.source();
    }
    [alt, dbg]
}

/// Each error names the path and the reason, and the rendered chain says the
/// reason once (no inner source repeating the outer message).
#[test]
fn error_chain_states_path_and_reason_once() {
    let _g = lock();
    let d = Scratch::new("chain");
    let missing = d.path("missing.vk");
    let raw = d.path("raw.vk");
    fs::write(&raw, [7u8; 64]).unwrap();
    let cases = [
        (
            load_verifying_key(&missing).unwrap_err(),
            missing.clone(),
            fs::metadata(&missing).unwrap_err().to_string(),
        ),
        (
            load_verifying_key(&raw).unwrap_err(),
            raw.clone(),
            KeyFileError::BadMagic.to_string(),
        ),
    ];
    for (e, path, reason) in cases {
        for text in anyhow_renderings(&e) {
            assert!(text.contains(&path.display().to_string()), "{text}");
            assert_eq!(text.matches(&reason).count(), 1, "{text}");
        }
    }
}
