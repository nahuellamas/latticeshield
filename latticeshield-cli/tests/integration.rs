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
    check_keygen("server", None, "Algorithm:      ML-DSA-87", 2592);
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
    check_keygen("client", None, "(ML-DSA-87)", 2592);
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
        assert!(stdout.contains("[default: ml-dsa-87]"), "{stdout}");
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

/// Control: matching keys of either algorithm pass the key step and fail on
/// the connection.
#[test]
fn vk_share_matching_keys_reach_connection() {
    for alg in [SignatureAlgorithm::MlDsa65, SignatureAlgorithm::MlDsa87] {
        let d = tempdir().unwrap();
        let save = latticeshield_bridge::identity::save_key_pair;
        save(d.path(), "server", alg).unwrap();
        save(d.path(), "admin", alg).unwrap();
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

// ── vk-share against a protocol v2 mock admin listener (T4.3d) ─────────────

use latticeshield_crypto::handshake_v2::ServerConfig;
use latticeshield_crypto::sig::{SigningKey, VerifyingKey};
use latticeshield_crypto::suite::suites_for_algorithm;
use latticeshield_crypto::transport;

enum Mock {
    /// Accepts `accepted` as the admin key and answers one GetVkToken.
    Serve {
        server_sk: SigningKey,
        accepted: VerifyingKey,
    },
    /// Reads the client hello and closes.
    CloseDuringHandshake,
    /// Completes the handshake, reads the command, sends `answer` and closes.
    RawAnswer {
        server_sk: SigningKey,
        accepted: VerifyingKey,
        answer: Vec<u8>,
    },
}

/// Mock admin listener on 127.0.0.1 (ephemeral port): one connection, every
/// wait bounded by `TEST_TIMEOUT`. Returns what it observed, or its failure.
fn spawn_mock(
    mock: Mock,
) -> (
    std::net::SocketAddr,
    std::thread::JoinHandle<Result<String, String>>,
) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        rt.block_on(async move {
            tokio::time::timeout(TEST_TIMEOUT, async move {
                let listener =
                    tokio::net::TcpListener::from_std(listener).map_err(|e| e.to_string())?;
                let (mut s, _) = listener.accept().await.map_err(|e| e.to_string())?;
                match mock {
                    Mock::CloseDuringHandshake => {
                        transport::read_handshake_frame(&mut s)
                            .await
                            .map_err(|e| e.to_string())?;
                        Ok("closed".to_string())
                    }
                    Mock::RawAnswer {
                        server_sk,
                        accepted,
                        answer,
                    } => {
                        use tokio::io::AsyncWriteExt;
                        let suites = suites_for_algorithm(server_sk.algorithm());
                        let cfg = ServerConfig::new(suites, server_sk, Some(vec![accepted]))
                            .map_err(|e| e.to_string())?;
                        let mut est = transport::server_handshake(
                            &mut s,
                            &cfg,
                            &mut rand_core::OsRng,
                            64 * 1024,
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                        est.channel
                            .read_frame(&mut s)
                            .await
                            .map_err(|e| e.to_string())?;
                        s.write_all(&answer).await.map_err(|e| e.to_string())?;
                        Ok("answered".to_string())
                    }
                    Mock::Serve {
                        server_sk,
                        accepted,
                    } => {
                        let suites = suites_for_algorithm(server_sk.algorithm());
                        let cfg = ServerConfig::new(suites, server_sk, Some(vec![accepted]))
                            .map_err(|e| e.to_string())?;
                        let mut est = match transport::server_handshake(
                            &mut s,
                            &cfg,
                            &mut rand_core::OsRng,
                            64 * 1024,
                        )
                        .await
                        {
                            Ok(est) => est,
                            Err(e) => return Ok(format!("handshake failed: {e}")),
                        };
                        let cmd = match est.channel.read_frame(&mut s).await {
                            Ok(latticeshield_crypto::channel::FrameResult::Data(d)) => d,
                            other => return Err(format!("mock: read command: {other:?}")),
                        };
                        let resp = br#"{"type":"VkToken","token":"tok123","url":"https://127.0.0.1:8443/vk/tok123"}"#;
                        est.channel
                            .write_frame(&mut s, resp)
                            .await
                            .map_err(|e| e.to_string())?;
                        Ok(String::from_utf8_lossy(&cmd).into_owned())
                    }
                }
            })
            .await
            .map_err(|_| "mock: deadline".to_string())?
        })
    });
    (addr, handle)
}

fn vk_share(addr: &str, bridge_vk: &Path, admin_sk: &Path) -> (i32, String, String) {
    run(&[
        "vk-share",
        "--admin-addr",
        addr,
        "--bridge-vk",
        bridge_vk.to_str().unwrap(),
        "--admin-sk",
        admin_sk.to_str().unwrap(),
    ])
}

/// Bridge key (`server.vk`) and admin key pair (`admin.sk`/`admin.vk`) in `d`.
fn keys(d: &Path, alg: SignatureAlgorithm) -> (SigningKey, VerifyingKey) {
    let (sk, vk) = latticeshield_crypto::sig::generate(alg, &mut rand_core::OsRng);
    keyfile::save_verifying_key(&d.join("server.vk"), &vk).unwrap();
    let admin_vk = latticeshield_bridge::identity::save_key_pair(d, "admin", alg).unwrap();
    (sk, admin_vk)
}

#[test]
fn vk_share_succeeds_against_v2_mock() {
    for alg in [SignatureAlgorithm::MlDsa87, SignatureAlgorithm::MlDsa65] {
        let d = tempdir().unwrap();
        let (server_sk, admin_vk) = keys(d.path(), alg);
        let (addr, mock) = spawn_mock(Mock::Serve {
            server_sk,
            accepted: admin_vk,
        });
        let (code, stdout, stderr) = vk_share(
            &addr.to_string(),
            &d.path().join("server.vk"),
            &d.path().join("admin.sk"),
        );
        let seen = mock.join().unwrap().unwrap();
        assert_eq!(code, 0, "{stderr}");
        assert!(seen.contains("\"cmd\":\"GetVkToken\""), "{seen}");
        assert!(
            stdout.contains("  https://127.0.0.1:8443/vk/tok123\n"),
            "{stdout}"
        );
        assert!(stdout.contains("Token: tok123\n"), "{stdout}");
    }
}

#[test]
fn vk_share_admin_key_not_accepted_is_reported_once() {
    let d = tempdir().unwrap();
    let (server_sk, _) = keys(d.path(), SignatureAlgorithm::MlDsa87);
    let (_, other) =
        latticeshield_crypto::sig::generate(SignatureAlgorithm::MlDsa87, &mut rand_core::OsRng);
    let (addr, mock) = spawn_mock(Mock::Serve {
        server_sk,
        accepted: other,
    });
    let (code, stdout, stderr) = vk_share(
        &addr.to_string(),
        &d.path().join("server.vk"),
        &d.path().join("admin.sk"),
    );
    let seen = mock.join().unwrap().unwrap();
    assert!(seen.starts_with("handshake failed"), "{seen}");
    assert_eq!(code, 1, "{stderr}");
    assert_eq!(stdout, "");
    assert_eq!(
        stderr.matches("the bridge rejected the admin key").count(),
        1,
        "{stderr}"
    );
}

#[test]
fn vk_share_wrong_bridge_vk_fails_authentication() {
    let d = tempdir().unwrap();
    let (_, admin_vk) = keys(d.path(), SignatureAlgorithm::MlDsa87);
    let (impostor, _) =
        latticeshield_crypto::sig::generate(SignatureAlgorithm::MlDsa87, &mut rand_core::OsRng);
    let (addr, mock) = spawn_mock(Mock::Serve {
        server_sk: impostor,
        accepted: admin_vk,
    });
    let (code, stdout, stderr) = vk_share(
        &addr.to_string(),
        &d.path().join("server.vk"),
        &d.path().join("admin.sk"),
    );
    let seen = mock.join().unwrap().unwrap();
    assert!(seen.starts_with("handshake failed"), "{seen}");
    assert_eq!(code, 1, "{stderr}");
    assert_eq!(stdout, "");
    assert!(
        stderr.contains("bridge authentication failed — is --bridge-vk correct?"),
        "{stderr}"
    );
    assert!(!stderr.contains("rejected the admin key"), "{stderr}");
}

#[test]
fn vk_share_admin_key_of_other_algorithm_never_connects() {
    for (bridge, admin) in [
        (SignatureAlgorithm::MlDsa87, SignatureAlgorithm::MlDsa65),
        (SignatureAlgorithm::MlDsa65, SignatureAlgorithm::MlDsa87),
    ] {
        let d = tempdir().unwrap();
        let (_, vk) = latticeshield_crypto::sig::generate(bridge, &mut rand_core::OsRng);
        keyfile::save_verifying_key(&d.path().join("server.vk"), &vk).unwrap();
        latticeshield_bridge::identity::save_key_pair(d.path(), "admin", admin).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let (code, stdout, stderr) = vk_share(
            &addr,
            &d.path().join("server.vk"),
            &d.path().join("admin.sk"),
        );
        assert_eq!(code, 1, "{stderr}");
        assert_eq!(stdout, "");
        assert!(
            stderr.contains(&format!(
                "is an {admin} key, but the bridge key {} is {bridge}",
                d.path().join("server.vk").display()
            )),
            "{stderr}"
        );
        // The CLI has exited: a connection would already be in the backlog.
        let accepted = listener.accept();
        assert!(
            matches!(&accepted, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "{accepted:?}"
        );
    }
}

#[test]
fn vk_share_close_during_handshake_is_one_transport_error() {
    let d = tempdir().unwrap();
    keys(d.path(), SignatureAlgorithm::MlDsa87);
    let (addr, mock) = spawn_mock(Mock::CloseDuringHandshake);
    let (code, stdout, stderr) = vk_share(
        &addr.to_string(),
        &d.path().join("server.vk"),
        &d.path().join("admin.sk"),
    );
    assert_eq!(mock.join().unwrap(), Ok("closed".to_string()));
    assert_eq!(code, 1, "{stderr}");
    assert_eq!(stdout, "");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(
        stderr.starts_with("Error: admin handshake failed: I/O error during the handshake"),
        "{stderr}"
    );
}

#[test]
fn keygen_defaults_are_ml_dsa_87_in_vk_info() {
    for target in ["server", "client"] {
        let dir = tempdir().unwrap();
        let (code, _, stderr) = run(&["keygen", target, dir.path().to_str().unwrap()]);
        assert_eq!(code, 0, "{stderr}");
        let vk = dir.path().join(format!("{target}.vk"));
        let (_, info, _) = run(&["vk-info", vk.to_str().unwrap()]);
        assert!(info.contains("Algorithm:   ML-DSA-87\n"), "{info}");
        assert!(
            info.contains("Size:        2592 bytes (raw verifying key)\n"),
            "{info}"
        );
    }
}

// ── T4.3h: vk-share failures say what to check ──────────────────────────────

/// Runs `vk-share` against a bridge that completes the handshake, reads the
/// command, sends `answer` and closes; returns the CLI's stderr.
fn stderr_after_handshake(answer: &[u8]) -> String {
    let d = tempdir().unwrap();
    let (server_sk, accepted) = keys(d.path(), SignatureAlgorithm::MlDsa87);
    let (addr, mock) = spawn_mock(Mock::RawAnswer {
        server_sk,
        accepted,
        answer: answer.to_vec(),
    });
    let (code, stdout, stderr) = vk_share(
        &addr.to_string(),
        &d.path().join("server.vk"),
        &d.path().join("admin.sk"),
    );
    assert_eq!(mock.join().unwrap(), Ok("answered".to_string()));
    assert_eq!(code, 1, "{stderr}");
    assert_eq!(stdout, "");
    stderr
}

/// An error frame after the handshake is reported by its reason; only an
/// authentication reason blames the admin key.
#[test]
fn vk_share_error_frame_after_handshake_is_reported_by_reason() {
    let rejected = "Error: admin handshake failed: the bridge rejected the admin key (--admin-sk)\n\
         hint: the bridge accepts only the admin key whose .vk is configured as [admin].control_plane_vk_path\n";
    for (code, expected) in [
        (0x04, rejected),
        (0x05, rejected),
        (
            0x03,
            "Error: admin handshake failed: the bridge reported MalformedMessage: malformed message: a handshake message could not be parsed\n",
        ),
        (
            0x7f,
            "Error: admin handshake failed: the bridge reported Unknown(127): reason code unknown to this build\n",
        ),
    ] {
        assert_eq!(
            stderr_after_handshake(&[0x04, 0, 0, 0, 1, code]),
            expected,
            "reason {code:#04x}"
        );
    }
}

/// A close, a cut or invalid error frame and garbage say nothing certain about
/// the admin key: reported as a connection or protocol failure.
#[test]
fn vk_share_other_failures_after_handshake_are_hedged() {
    const HINT: &str = "\nhint: this is a connection or protocol failure; it may also mean a rejected admin key (--admin-sk), see the bridge log\n";
    for (answer, cause) in [
        (&[][..], "I/O error: early eof"),
        (
            &[0x04, 0, 0, 0, 1],
            "I/O error during the handshake: early eof",
        ),
        (&[0xAB; 64], "invalid frame: unknown frame type: 0xab"),
    ] {
        assert_eq!(
            stderr_after_handshake(answer),
            format!("Error: reading response frame: {cause}{HINT}"),
            "{answer:?}"
        );
    }
    let invalid = stderr_after_handshake(&[0x04, 0, 0, 0, 2, 0x04, 0x04]);
    assert!(
        invalid.starts_with("Error: reading response frame: "),
        "{invalid}"
    );
    assert!(invalid.ends_with(HINT), "{invalid}");
}

#[test]
fn vk_share_no_acceptable_suite_names_the_settings_to_compare() {
    let d = tempdir().unwrap();
    keys(d.path(), SignatureAlgorithm::MlDsa87);
    let (server_sk, accepted) =
        latticeshield_crypto::sig::generate(SignatureAlgorithm::MlDsa65, &mut rand_core::OsRng);
    let (addr, mock) = spawn_mock(Mock::Serve {
        server_sk,
        accepted,
    });
    let (code, stdout, stderr) = vk_share(
        &addr.to_string(),
        &d.path().join("server.vk"),
        &d.path().join("admin.sk"),
    );
    assert_eq!(
        mock.join().unwrap(),
        Ok("handshake failed: handshake failed: no acceptable suite".to_string())
    );
    assert_eq!(code, 1, "{stderr}");
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        "Error: admin handshake failed: the bridge reported NoAcceptableSuite: no acceptable suite: none of the offered suites is accepted\n\
         hint: compare the algorithm of --bridge-vk (ML-DSA-87, suite p384-mlkem1024) with [crypto].allowed_suites on the bridge\n"
    );
}

// ── T4.3h: key generation never destroys an existing key ────────────────────

/// Every `keygen` target, with the two files it writes.
const KEYGEN_TARGETS: [(&str, [&str; 2]); 4] = [
    ("server", ["server.sk", "server.vk"]),
    ("client", ["client.sk", "client.vk"]),
    ("tls", ["tls.crt", "tls.key"]),
    ("release", ["release.sk", "release.vk"]),
];

/// Name and content of every file in `dir`, sorted by name.
fn snapshot(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            let name = e.file_name().into_string().unwrap();
            (name, std::fs::read(e.path()).unwrap())
        })
        .collect();
    files.sort();
    files
}

/// Runs `keygen target dir` and requires the refusal naming `existing`, with
/// `dir` unchanged.
fn assert_keygen_refused(target: &str, dir: &Path, existing: &[&str]) {
    let before = snapshot(dir);
    let (code, stdout, stderr) = run(&["keygen", target, dir.to_str().unwrap()]);
    let names: Vec<_> = existing
        .iter()
        .map(|n| dir.join(n).display().to_string())
        .collect();
    assert_eq!(
        stderr,
        format!(
            "Error: refusing to overwrite {}; nothing was written (use --force to overwrite)\n",
            names.join(", ")
        ),
        "{target}"
    );
    assert_eq!(code, 1, "{target}");
    assert_eq!(stdout, "", "{target}");
    assert!(snapshot(dir) == before, "{target}: files changed");
}

#[test]
fn keygen_refuses_to_overwrite_an_existing_pair() {
    for (target, files) in KEYGEN_TARGETS {
        let dir = tempdir().unwrap();
        let (code, _, stderr) = run(&["keygen", target, dir.path().to_str().unwrap()]);
        assert_eq!(code, 0, "{target}: {stderr}");
        assert_eq!(snapshot(dir.path()).len(), 2, "{target}");
        assert_keygen_refused(target, dir.path(), &files);
    }
}

#[test]
fn keygen_refuses_when_only_one_file_of_the_pair_exists() {
    for (target, files) in KEYGEN_TARGETS {
        for lone in files {
            let dir = tempdir().unwrap();
            std::fs::write(dir.path().join(lone), b"lone file").unwrap();
            assert_keygen_refused(target, dir.path(), &[lone]);
        }
    }
}

/// DER bytes of a one-block PEM file.
fn pem_body(file: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let text = std::str::from_utf8(file).unwrap();
    let (mut der, mut bits, mut acc) = (Vec::new(), 0, 0u32);
    for c in text
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .flat_map(str::bytes)
    {
        if c == b'=' {
            break;
        }
        acc = (acc << 6) | ALPHABET.iter().position(|a| *a == c).unwrap() as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            der.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    der
}

/// The uncompressed P-256 public point that ends a generated PKCS#8 private key.
/// Read by hand: loading the pair through rustls needs a process-wide
/// CryptoProvider, which this crate has no dependency to install.
fn p256_public_point(private: &[u8]) -> Vec<u8> {
    let der = pem_body(private);
    let point = der[der.len() - 65..].to_vec();
    // BIT STRING, 66 bytes, no unused bits, then the uncompressed-point marker.
    assert_eq!(
        der[der.len() - 68..der.len() - 64],
        [0x03, 0x42, 0x00, 0x04]
    );
    point
}

/// A dangling symlink or a directory at the path of either file is refused, with
/// the directory given as absolute, with a trailing slash or relative.
#[test]
fn keygen_refuses_a_dangling_symlink_or_directory_at_either_path() {
    for (keygen_target, files) in KEYGEN_TARGETS {
        for name in files {
            for symlink in [true, false] {
                let parent = tempdir().unwrap();
                let dir = parent.path().join("keys");
                std::fs::create_dir(&dir).unwrap();
                let path = dir.join(name);
                let target = parent.path().join("missing");
                if symlink {
                    std::os::unix::fs::symlink(&target, &path).unwrap();
                } else {
                    std::fs::create_dir(&path).unwrap();
                }
                let absolute = dir.to_str().unwrap().to_string();
                for arg in [&absolute, &format!("{absolute}/"), "keys"] {
                    let label = format!("{keygen_target} {arg} {name} symlink={symlink}");
                    let out = cli()
                        .args(["keygen", keygen_target, arg])
                        .current_dir(parent.path())
                        .output()
                        .unwrap();
                    assert_eq!(out.status.code(), Some(1), "{label}: {out:?}");
                    assert!(out.stdout.is_empty(), "{label}: {out:?}");
                    assert_eq!(
                        String::from_utf8(out.stderr).unwrap(),
                        format!(
                            "Error: refusing to overwrite {}; nothing was written (use --force to overwrite)\n",
                            Path::new(arg).join(name).display()
                        ),
                        "{label}"
                    );
                    if symlink {
                        assert_eq!(std::fs::read_link(&path).unwrap(), target, "{label}");
                        assert!(!target.exists(), "{label}: target created");
                    } else {
                        assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0, "{label}");
                    }
                    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "{label}");
                    assert_eq!(
                        std::fs::read_dir(parent.path()).unwrap().count(),
                        1,
                        "{label}"
                    );
                }
            }
        }
    }
}

#[test]
fn keygen_with_force_replaces_the_pair() {
    for (target, files) in KEYGEN_TARGETS {
        let dir = tempdir().unwrap();
        let d = dir.path().to_str().unwrap();
        assert_eq!(run(&["keygen", target, d]).0, 0, "{target}");
        let before = snapshot(dir.path());
        let (code, _, stderr) = run(&["keygen", target, d, "--force"]);
        assert_eq!(code, 0, "{target}: {stderr}");
        let after = snapshot(dir.path());
        assert_eq!(after.len(), 2, "{target}");
        for (old, new) in before.iter().zip(&after) {
            assert_eq!(old.0, new.0, "{target}");
            assert!(old.1 != new.1, "{target}: {} was not replaced", old.0);
        }
        let [a, b] = files.map(|f| dir.path().join(f));
        if target == "tls" {
            let cert = pem_body(&std::fs::read(&a).unwrap());
            let certifies = |private: &[u8]| {
                let point = p256_public_point(private);
                cert.windows(point.len()).any(|w| w == point)
            };
            assert!(
                certifies(&std::fs::read(&b).unwrap()),
                "the new pair does not match"
            );
            // Control: the replaced private key does not match the new certificate.
            assert!(!certifies(&before[1].1), "a mismatched pair was accepted");
        } else {
            let sk = keyfile::load_signing_key(&a).unwrap();
            assert_eq!(
                sk.verifying_key(),
                keyfile::load_verifying_key(&b).unwrap(),
                "{target}"
            );
        }
    }
}

#[test]
fn keygen_help_documents_force() {
    for (target, _) in KEYGEN_TARGETS {
        let (code, stdout, _) = run(&["keygen", target, "--help"]);
        assert_eq!(code, 0, "{target}");
        assert!(stdout.contains("--force"), "{target}: {stdout}");
        assert!(
            stdout.contains("Overwrite existing files (the previous key is lost)"),
            "{target}: {stdout}"
        );
    }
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
