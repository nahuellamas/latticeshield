use assert_cmd::Command;
use latticeshield_crypto::keyfile;
use latticeshield_crypto::suite::SignatureAlgorithm;
use predicates::prelude::*;
use std::path::Path;
use tempfile::tempdir;

/// Upper bound for any process or listener a test starts; a hung CLI is killed.
const TEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The CLI under test, killed if it runs longer than `TEST_TIMEOUT`.
fn cli() -> Command {
    let mut cmd = Command::cargo_bin("latticeshield").unwrap();
    cmd.timeout(TEST_TIMEOUT);
    cmd
}

// ── Phase 7.1 ───────────────────────────────────────────────────────────────

/// No args → exit 0 + banner contains "LatticeShield" and "COMMANDS:"
#[test]
fn no_args_shows_banner() {
    cli()
        .assert()
        .success()
        .stdout(predicate::str::contains("LatticeShield"))
        .stdout(predicate::str::contains("COMMANDS:"));
}

// ── Phase 7.2 ───────────────────────────────────────────────────────────────

/// `keygen server <dir>` → exit 0, server.sk (0o600) + server.vk (0o644) created
#[test]
fn keygen_server_creates_files() {
    let dir = tempdir().unwrap();
    cli()
        .args(["keygen", "server", dir.path().to_str().unwrap()])
        .assert()
        .success();

    let sk = dir.path().join("server.sk");
    let vk = dir.path().join("server.vk");

    assert!(sk.exists(), "server.sk must exist");
    assert!(vk.exists(), "server.vk must exist");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sk_mode = std::fs::metadata(&sk).unwrap().permissions().mode() & 0o777;
        let vk_mode = std::fs::metadata(&vk).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            sk_mode, 0o600,
            "server.sk must have mode 0o600, got {:o}",
            sk_mode
        );
        assert_eq!(
            vk_mode, 0o644,
            "server.vk must have mode 0o644, got {:o}",
            vk_mode
        );
    }
}

// ── Phase 7.3 ───────────────────────────────────────────────────────────────

/// `keygen client <dir>` → exit 0, client.sk (0o600) + client.vk (0o644) created
#[test]
fn keygen_client_creates_files() {
    let dir = tempdir().unwrap();
    cli()
        .args(["keygen", "client", dir.path().to_str().unwrap()])
        .assert()
        .success();

    let sk = dir.path().join("client.sk");
    let vk = dir.path().join("client.vk");

    assert!(sk.exists(), "client.sk must exist");
    assert!(vk.exists(), "client.vk must exist");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let sk_mode = std::fs::metadata(&sk).unwrap().permissions().mode() & 0o777;
        let vk_mode = std::fs::metadata(&vk).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            sk_mode, 0o600,
            "client.sk must have mode 0o600, got {:o}",
            sk_mode
        );
        assert_eq!(
            vk_mode, 0o644,
            "client.vk must have mode 0o644, got {:o}",
            vk_mode
        );
    }
}

// ── Phase 7.4 ───────────────────────────────────────────────────────────────

/// `keygen tls <dir>` → exit 0, tls.crt + tls.key created, cert starts with PEM header
#[test]
fn keygen_tls_creates_files() {
    let dir = tempdir().unwrap();
    cli()
        .args(["keygen", "tls", dir.path().to_str().unwrap()])
        .assert()
        .success();

    let crt = dir.path().join("tls.crt");
    let key = dir.path().join("tls.key");

    assert!(crt.exists(), "tls.crt must exist");
    assert!(key.exists(), "tls.key must exist");

    let crt_content = std::fs::read_to_string(&crt).unwrap();
    assert!(
        crt_content.starts_with("-----BEGIN CERTIFICATE-----"),
        "tls.crt must be a PEM certificate, got: {:?}",
        &crt_content[..crt_content.len().min(50)]
    );
}

// ── Phase 7.5 (v2 key files, T4.3b) ──────────────────────────────────────────

fn run(args: &[&str]) -> (i32, String, String) {
    let out = cli().args(args).output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn fp_of(path: &Path) -> String {
    keyfile::fingerprint(&keyfile::load_verifying_key(path).unwrap())
}

fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn check_keygen(target: &str, alg: Option<&str>, name: &str, vk_len: usize) {
    let dir = tempdir().unwrap();
    let d = dir.path().to_str().unwrap();
    let mut args = vec!["keygen", target, d];
    if let Some(a) = alg {
        args.extend(["--algorithm", a]);
    }
    let (code, stdout, stderr) = run(&args);
    assert_eq!(code, 0, "{stderr}");
    let sk = dir.path().join(format!("{target}.sk"));
    let vk = dir.path().join(format!("{target}.vk"));
    let (skb, vkb) = (std::fs::read(&sk).unwrap(), std::fs::read(&vk).unwrap());
    assert_eq!(&skb[..4], b"LSK2");
    assert_eq!(&vkb[..4], b"LSK2");
    assert_eq!(skb.len(), 38);
    assert_eq!(vkb.len(), 6 + vk_len);
    assert_eq!(mode(&sk), 0o600);
    assert_eq!(mode(&vk), 0o644);
    let fp_line = format!("  Fingerprint:    SHA-384:{}", fp_of(&vk));
    assert!(stdout.lines().any(|l| l == fp_line), "{stdout}");
    assert!(stdout.contains(name), "{stdout}");
    // keygen and vk-info agree on the fingerprint
    let (code, info, _) = run(&["vk-info", vk.to_str().unwrap()]);
    assert_eq!(code, 0);
    let info_line = format!("Fingerprint: SHA-384:{}", fp_of(&vk));
    assert!(info.lines().any(|l| l == info_line), "{info}");
}

#[test]
fn keygen_server_default_and_each_algorithm() {
    check_keygen("server", None, "Algorithm:      ML-DSA-65", 1952);
    check_keygen(
        "server",
        Some("ml-dsa-65"),
        "Algorithm:      ML-DSA-65",
        1952,
    );
    check_keygen(
        "server",
        Some("ml-dsa-87"),
        "Algorithm:      ML-DSA-87",
        2592,
    );
}

#[test]
fn keygen_client_default_and_each_algorithm() {
    check_keygen("client", None, "(ML-DSA-65)", 1952);
    check_keygen("client", Some("ml-dsa-65"), "(ML-DSA-65)", 1952);
    check_keygen("client", Some("ml-dsa-87"), "(ML-DSA-87)", 2592);
}

#[test]
fn keygen_invalid_algorithm_is_usage_error_and_writes_nothing() {
    for target in ["server", "client"] {
        let dir = tempdir().unwrap();
        let out = dir.path().join("k");
        let (code, stdout, stderr) = run(&[
            "keygen",
            target,
            out.to_str().unwrap(),
            "--algorithm",
            "ml-dsa-44",
        ]);
        assert_eq!(code, 2);
        assert_eq!(stdout, "");
        assert!(
            stderr.contains("invalid value 'ml-dsa-44' for '--algorithm <ALGORITHM>'"),
            "{stderr}"
        );
        assert!(
            stderr.contains("[possible values: ml-dsa-65, ml-dsa-87]"),
            "{stderr}"
        );
        assert!(!out.exists());
    }
}

#[test]
fn keygen_help_mentions_algorithm() {
    for target in ["server", "client"] {
        let (code, stdout, _) = run(&["keygen", target, "--help"]);
        assert_eq!(code, 0);
        assert!(stdout.contains("--algorithm <ALGORITHM>"), "{stdout}");
        assert!(stdout.contains("[default: ml-dsa-65]"), "{stdout}");
        assert!(
            stdout.contains("[possible values: ml-dsa-65, ml-dsa-87]"),
            "{stdout}"
        );
    }
}

#[test]
fn vk_info_v2_keys() {
    for (alg, len, name) in [
        (SignatureAlgorithm::MlDsa65, 1952, "ML-DSA-65"),
        (SignatureAlgorithm::MlDsa87, 2592, "ML-DSA-87"),
    ] {
        let dir = tempdir().unwrap();
        latticeshield_bridge::identity::save_key_pair(dir.path(), "server", alg).unwrap();
        let vk = dir.path().join("server.vk");
        let (code, stdout, stderr) = run(&["vk-info", vk.to_str().unwrap()]);
        assert_eq!(code, 0, "{stderr}");
        let fp = fp_of(&vk);
        assert_eq!(fp.len(), 96);
        assert_eq!(
            stdout,
            format!(
                "File:        {}\nAlgorithm:   {name}\nSize:        {len} bytes (raw verifying key)\nFingerprint: SHA-384:{fp}\n",
                vk.display()
            )
        );
    }
}

fn vk_info_refused(path: &Path, expected: &str) {
    let (code, stdout, stderr) = run(&["vk-info", path.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert_eq!(stdout, "");
    assert_eq!(
        stderr.lines().next(),
        Some(format!("Error: {expected}").as_str())
    );
}

#[test]
fn vk_info_refuses_non_v2_verifying_key_files() {
    let dir = tempdir().unwrap();
    let p = |n: &str| dir.path().join(n);
    std::fs::write(p("raw.vk"), [7u8; 1952]).unwrap();
    vk_info_refused(
        &p("raw.vk"),
        &format!(
            "{}: not a LatticeShield v2 verifying-key file; keys are created with `latticeshield keygen server|client` or `latticeshield-bridge keygen|admin-keygen`",
            p("raw.vk").display()
        ),
    );
    latticeshield_bridge::identity::save_key_pair(
        dir.path(),
        "server",
        SignatureAlgorithm::MlDsa65,
    )
    .unwrap();
    vk_info_refused(
        &p("server.sk"),
        &format!(
            "{}: expected a Verifying key file, found a Signing key file",
            p("server.sk").display()
        ),
    );
    std::fs::write(p("garbage.vk"), b"xx").unwrap();
    vk_info_refused(
        &p("garbage.vk"),
        &format!(
            "{}: key file is shorter than its header",
            p("garbage.vk").display()
        ),
    );
    let (code, stdout, stderr) = run(&["vk-info", p("missing.vk").to_str().unwrap()]);
    assert_eq!(code, 1);
    assert_eq!(stdout, "");
    assert!(
        stderr.starts_with(&format!("Error: {}: ", p("missing.vk").display())),
        "{stderr}"
    );
    assert!(stderr.contains("No such file"), "{stderr}");
}

/// ML-DSA-87 admin or bridge key → v1 adapter error before any connection.
#[test]
fn vk_share_refuses_ml_dsa_87_keys_before_connecting() {
    let d65 = tempdir().unwrap();
    let d87 = tempdir().unwrap();
    let save = latticeshield_bridge::identity::save_key_pair;
    save(d65.path(), "server", SignatureAlgorithm::MlDsa65).unwrap();
    save(d65.path(), "admin", SignatureAlgorithm::MlDsa65).unwrap();
    save(d87.path(), "server", SignatureAlgorithm::MlDsa87).unwrap();
    save(d87.path(), "admin", SignatureAlgorithm::MlDsa87).unwrap();
    let cases = [
        (d87.path().join("server.vk"), d65.path().join("admin.sk")),
        (d65.path().join("server.vk"), d87.path().join("admin.sk")),
    ];
    for (vk, sk) in cases {
        let (code, stdout, stderr) = run(&[
            "vk-share",
            "--admin-addr",
            "127.0.0.1:1",
            "--bridge-vk",
            vk.to_str().unwrap(),
            "--admin-sk",
            sk.to_str().unwrap(),
        ]);
        assert_eq!(code, 1);
        assert_eq!(stdout, "");
        assert!(
            stderr.contains("this build still speaks protocol v1, which needs an ML-DSA-65 key"),
            "{stderr}"
        );
        assert!(!stderr.contains("connecting"), "{stderr}");
    }
}

/// Control: ML-DSA-65 keys pass the key step and fail on the connection.
#[test]
fn vk_share_ml_dsa_65_keys_reach_connection() {
    let d = tempdir().unwrap();
    let save = latticeshield_bridge::identity::save_key_pair;
    save(d.path(), "server", SignatureAlgorithm::MlDsa65).unwrap();
    save(d.path(), "admin", SignatureAlgorithm::MlDsa65).unwrap();
    let (code, _, stderr) = run(&[
        "vk-share",
        "--admin-addr",
        "127.0.0.1:1",
        "--bridge-vk",
        d.path().join("server.vk").to_str().unwrap(),
        "--admin-sk",
        d.path().join("admin.sk").to_str().unwrap(),
    ]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("connecting to admin channel at 127.0.0.1:1"),
        "{stderr}"
    );
}

/// Fix 1: vk-info on a raw client.vk / admin.vk names the keygen commands,
/// never the pinned-server-key "fetch again" hint.
#[test]
fn vk_info_raw_file_message_is_generic() {
    let dir = tempdir().unwrap();
    for name in ["client.vk", "admin.vk"] {
        let path = dir.path().join(name);
        std::fs::write(&path, [7u8; 1952]).unwrap();
        vk_info_refused(
            &path,
            &format!(
                "{}: not a LatticeShield v2 verifying-key file; keys are created with `latticeshield keygen server|client` or `latticeshield-bridge keygen|admin-keygen`",
                path.display()
            ),
        );
    }
}

/// Pins existing behaviour: a directory and an empty file give exit 1 and
/// one error line.
#[test]
fn vk_info_directory_and_empty_file() {
    let dir = tempdir().unwrap();
    let empty = dir.path().join("empty.vk");
    std::fs::write(&empty, b"").unwrap();
    for (path, reason) in [
        (dir.path().to_path_buf(), "not a regular file"),
        (empty, "key file is shorter than its header"),
    ] {
        let (code, stdout, stderr) = run(&["vk-info", path.to_str().unwrap()]);
        assert_eq!(code, 1);
        assert_eq!(stdout, "");
        assert_eq!(stderr, format!("Error: {}: {reason}\n", path.display()));
    }
}

/// Pins existing behaviour: under umask 000 the signing key is still 0600.
#[test]
fn keygen_server_under_umask_000_keeps_sk_0600() {
    let dir = tempdir().unwrap();
    let bin = assert_cmd::cargo::cargo_bin("latticeshield");
    let out = Command::new("sh")
        .timeout(TEST_TIMEOUT)
        .arg("-c")
        .arg("umask 000; exec \"$0\" keygen server \"$1\"")
        .arg(&bin)
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(mode(&dir.path().join("server.sk")), 0o600);
    assert_eq!(mode(&dir.path().join("server.vk")), 0o644);
}

/// Fix 2: a 0644 verifying-key file given as --admin-sk reports the wrong
/// kind, not chmod, and never connects.
#[test]
fn vk_share_admin_sk_given_a_vk_reports_wrong_kind() {
    let d = tempdir().unwrap();
    let save = latticeshield_bridge::identity::save_key_pair;
    save(d.path(), "server", SignatureAlgorithm::MlDsa65).unwrap();
    save(d.path(), "admin", SignatureAlgorithm::MlDsa65).unwrap();
    let admin_vk = d.path().join("admin.vk");
    assert_eq!(mode(&admin_vk), 0o644);
    let (code, stdout, stderr) = run(&[
        "vk-share",
        "--admin-addr",
        "127.0.0.1:1",
        "--bridge-vk",
        d.path().join("server.vk").to_str().unwrap(),
        "--admin-sk",
        admin_vk.to_str().unwrap(),
    ]);
    assert_eq!(code, 1);
    assert_eq!(stdout, "");
    assert!(
        stderr.contains(&format!(
            "{}: expected a Signing key file, found a Verifying key file; give the signing key (.sk), not the verifying key (.vk)",
            admin_vk.display()
        )),
        "{stderr}"
    );
    assert!(!stderr.contains("chmod"), "{stderr}");
    assert!(!stderr.contains("connecting"), "{stderr}");
    // a real signing key with loose permissions keeps the chmod advice
    let admin_sk = d.path().join("admin.sk");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&admin_sk, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (code, _, stderr) = run(&[
        "vk-share",
        "--admin-addr",
        "127.0.0.1:1",
        "--bridge-vk",
        d.path().join("server.vk").to_str().unwrap(),
        "--admin-sk",
        admin_sk.to_str().unwrap(),
    ]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("mode 644") && stderr.contains("chmod 600"),
        "{stderr}"
    );
}

/// Fix 3: a bridge that resets the connection after the admin handshake
/// response: the cause appears once, plus a hint about the admin key.
#[test]
fn vk_share_reset_after_handshake_states_cause_once() {
    use std::io::{Read, Write};
    let d = tempdir().unwrap();
    let (bridge_sk, bridge_vk) =
        latticeshield_crypto::sig::generate(SignatureAlgorithm::MlDsa65, &mut rand_core::OsRng);
    keyfile::save_verifying_key(&d.path().join("server.vk"), &bridge_vk).unwrap();
    latticeshield_bridge::identity::save_key_pair(d.path(), "admin", SignatureAlgorithm::MlDsa65)
        .unwrap();
    let v1_sk = latticeshield_crypto::v1_signing_key(&bridge_sk).unwrap();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    // The mock bridge returns its failure instead of panicking, so the CLI's
    // own error is reported first; every wait in it is bounded.
    let server = std::thread::spawn(move || -> Result<(), String> {
        let e = |what: &str, err: std::io::Error| format!("mock bridge: {what}: {err}");
        listener
            .set_nonblocking(true)
            .map_err(|x| e("nonblocking", x))?;
        let deadline = std::time::Instant::now() + TEST_TIMEOUT;
        let mut s = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(x) if x.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        return Err("mock bridge: no connection before the deadline".into());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(x) => return Err(e("accept", x)),
            }
        };
        s.set_nonblocking(false).map_err(|x| e("blocking", x))?;
        s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .map_err(|x| e("read timeout", x))?;
        let hs = latticeshield_crypto::ServerHandshake::new(&mut rand_core::OsRng);
        let hello = hs
            .server_hello_signed_bytes(&v1_sk, &mut rand_core::OsRng)
            .map_err(|x| format!("mock bridge: hello: {x:?}"))?;
        s.write_all(&hello).map_err(|x| e("write hello", x))?;
        let mut resp = vec![0u8; latticeshield_crypto::CLIENT_RESPONSE_SIGNED_LEN];
        s.read_exact(&mut resp).map_err(|x| e("read response", x))?;
        // Wait (bounded) until the command frame has started to arrive, then
        // close with SO_LINGER = 0 so the kernel always sends a reset.
        let mut first = [0u8; 1];
        s.read_exact(&mut first).map_err(|x| e("read command", x))?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .map_err(|x| e("runtime", x))?;
        let _guard = rt.enter();
        s.set_nonblocking(true).map_err(|x| e("nonblocking", x))?;
        let s = tokio::net::TcpStream::from_std(s).map_err(|x| e("from_std", x))?;
        s.set_zero_linger().map_err(|x| e("linger", x))?;
        drop(s);
        Ok(())
    });

    let out = cli()
        .args([
            "vk-share",
            "--admin-addr",
            &addr.to_string(),
            "--bridge-vk",
            d.path().join("server.vk").to_str().unwrap(),
            "--admin-sk",
            d.path().join("admin.sk").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    let served = server.join().unwrap();
    assert_eq!(
        served,
        Ok(()),
        "CLI exit {:?}, stderr: {stderr}",
        out.status
    );
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert_eq!(
        stderr.to_lowercase().matches("reset by").count(),
        1,
        "{stderr}"
    );
    assert!(
        stderr.contains("usually means the bridge rejected the admin key"),
        "{stderr}"
    );
}

// ── Phase 7.7 ───────────────────────────────────────────────────────────────

/// `keygen server <dir>` must NOT print the ASCII art banner to stdout
#[test]
fn banner_not_shown_on_subcommand() {
    let dir = tempdir().unwrap();
    cli()
        .args(["keygen", "server", dir.path().to_str().unwrap()])
        .assert()
        .success()
        .stdout(
            predicate::str::contains(
                "\u{2554}\u{2550}\u{2550}\u{2566}\u{2550}\u{2550}\u{2566}\u{2550}\u{2550}\u{2557}",
            )
            .not(),
        );
}
