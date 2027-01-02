//! Binary-level tests of the v2 key files (T4.3b) and the v2 wire (T4.3c):
//! `keygen` / `admin-keygen` with `--algorithm` (default ML-DSA-87), a bridge
//! refusing a key that cannot serve `[crypto].allowed_suites`, and a default
//! bridge serving suite 0x0002.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use latticeshield_crypto::keyfile;

mod reference_cloud;
use reference_cloud::Cloud;

const BIN: &str = env!("CARGO_BIN_EXE_latticeshield-bridge");

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

/// Checks the files of one generated pair and the printed summary.
fn assert_pair(dir: &Path, stem: &str, out: &Output, name: &str, vk_len: usize) {
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let sk_path = dir.join(format!("{stem}.sk"));
    let vk_path = dir.join(format!("{stem}.vk"));
    let sk = std::fs::read(&sk_path).unwrap();
    let vk_file = std::fs::read(&vk_path).unwrap();
    assert_eq!(&sk[..4], b"LSK2");
    assert_eq!(sk.len(), 38);
    assert_eq!(&vk_file[..4], b"LSK2");
    assert_eq!(vk_file.len(), 6 + vk_len);
    assert_eq!(mode(&sk_path), 0o600);
    assert_eq!(mode(&vk_path), 0o644);
    let vk = keyfile::load_verifying_key(&vk_path).unwrap();
    assert_eq!(
        keyfile::load_signing_key(&sk_path).unwrap().verifying_key(),
        vk
    );
    let stdout = String::from_utf8(out.stdout.clone()).unwrap();
    assert!(
        stdout.contains(&format!("Algorithm:      {name}\n")),
        "{stdout}"
    );
    let fp = format!("Fingerprint:    SHA-384:{}\n", keyfile::fingerprint(&vk));
    assert!(stdout.contains(&fp), "{stdout}");
    assert!(stdout.contains(&sk_path.display().to_string()), "{stdout}");
    assert!(stdout.contains(&vk_path.display().to_string()), "{stdout}");
}

#[test]
fn keygen_and_admin_keygen_per_algorithm() {
    for (cmd, stem) in [("keygen", "server"), ("admin-keygen", "admin")] {
        let cases: [(&[&str], &str, usize); 3] = [
            (&[], "ML-DSA-87", 2592),
            (&["--algorithm", "ml-dsa-65"], "ML-DSA-65", 1952),
            (&["--algorithm", "ml-dsa-87"], "ML-DSA-87", 2592),
        ];
        for (extra, name, vk_len) in cases {
            let dir = tempfile::tempdir().unwrap();
            let d = dir.path().to_str().unwrap();
            let mut args = vec![cmd, d];
            args.extend_from_slice(extra);
            let out = run(&args);
            assert_pair(dir.path(), stem, &out, name, vk_len);
        }
    }
}

#[test]
fn keygen_rejects_unknown_algorithm_and_writes_nothing() {
    for cmd in ["keygen", "admin-keygen"] {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("keys");
        let out = run(&[cmd, target.to_str().unwrap(), "--algorithm", "ml-dsa-44"]);
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains("ml-dsa-44"), "{stderr}");
        assert!(stderr.contains("ml-dsa-65"), "{stderr}");
        assert!(stderr.contains("ml-dsa-87"), "{stderr}");
        assert!(!target.exists(), "no directory or key file may be created");
    }
}

/// A server key that cannot serve the allowed suites, or an accepted key of
/// another algorithm than the server key, stops the bridge before any listener
/// with a message naming the setting, the key file, its algorithm and the fix.
#[test]
fn bridge_with_key_that_cannot_serve_allowed_suites_fails_and_does_not_listen() {
    let keys = tempfile::tempdir().unwrap();
    let k = keys.path().to_str().unwrap();
    assert_eq!(
        run(&["admin-keygen", k, "--algorithm", "ml-dsa-65"])
            .status
            .code(),
        Some(0)
    );
    let vk65 = keys.path().join("admin.vk");
    let cases = [
        // ML-DSA-65 server key with the default allowed_suites.
        (
            "server",
            "--algorithm ml-dsa-65",
            "[auth]\nrequire_client_auth = false\n".to_string(),
            vec![
                "[crypto].allowed_suites = [\"p384-mlkem1024\"] necesita una clave de servidor ML-DSA-87"
                    .to_string(),
                "server.sk es ML-DSA-65".to_string(),
                "`latticeshield-bridge keygen <dir> --algorithm ml-dsa-87`".to_string(),
                "cambia [crypto].allowed_suites a [\"x25519-mlkem768\"]".to_string(),
            ],
        ),
        (
            "auth",
            "",
            format!("[auth]\nclient_vk_path = \"{}\"\n", vk65.display()),
            vec![
                format!("[auth].client_vk_path {} es ML-DSA-65", vk65.display()),
                "server.sk es ML-DSA-87".to_string(),
                "`latticeshield keygen client <dir> --algorithm ml-dsa-87`".to_string(),
            ],
        ),
        (
            "admin",
            "",
            format!(
                "[auth]\nrequire_client_auth = false\n\n[admin]\nenabled = true\n\
                 listen_addr = \"{}\"\ncontrol_plane_vk_path = \"{}\"\n",
                free_addr(),
                vk65.display()
            ),
            vec![
                format!("[admin].control_plane_vk_path {} es ML-DSA-65", vk65.display()),
                "`latticeshield-bridge admin-keygen <dir> --algorithm ml-dsa-87`".to_string(),
            ],
        ),
    ];
    for (label, keygen_args, extra, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let (config, listen, metrics) = write_config_with(dir.path(), keygen_args, &extra);
        let _held = hold(&[listen, metrics]);
        let out = run_expect_exit(&config, label);
        assert_nothing_started(&out);
        let stderr = String::from_utf8(out.stderr.clone()).unwrap();
        assert_eq!(out.status.code(), Some(1), "{label}: {stderr}");
        for e in expected {
            assert!(stderr.contains(&e), "{label}: missing {e:?} in {stderr}");
        }
    }
}

// ── T4.3b verification follow-up ─────────────────────────────────────────────

/// An address nothing listens on, never handed out twice by this process. The port
/// is below the ephemeral ranges (Linux 32768+, macOS 49152+): an ephemeral one can
/// be taken by any other connection before the bridge under test binds it. The check
/// connects instead of binding: a bridge another test starts at that moment could
/// inherit the bound socket and keep the port. The process id staggers the start so
/// test processes running at the same time do not walk the same ports.
fn free_addr() -> std::net::SocketAddr {
    use std::sync::atomic::{AtomicU32, Ordering};
    const FIRST_PORT: u32 = 20_000;
    const PORT_COUNT: u32 = 12_000;
    /// Ports between the starts of two processes with consecutive ids.
    const PROCESS_STRIDE: u32 = 100;
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let start = std::process::id() % (PORT_COUNT / PROCESS_STRIDE) * PROCESS_STRIDE;
    for _ in 0..PORT_COUNT {
        let port = FIRST_PORT + (start + NEXT.fetch_add(1, Ordering::Relaxed)) % PORT_COUNT;
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port as u16));
        if std::net::TcpStream::connect(addr).is_err() {
            return addr;
        }
    }
    panic!("no free port from {FIRST_PORT} on");
}

/// Kills the child on drop so a failing assertion never leaves a bridge running.
struct Killer(Option<std::process::Child>);

impl Drop for Killer {
    fn drop(&mut self) {
        if let Some(c) = self.0.as_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn spawn_bridge(config: &Path) -> Killer {
    spawn_bridge_env(config, &[])
}

/// `spawn_bridge` with only `envs` of the variables that change what the bridge
/// logs or warns about, and uncoloured logs.
fn spawn_bridge_env(config: &Path, envs: &[(&str, &str)]) -> Killer {
    Killer(Some(
        Command::new(BIN)
            .args(["run", "--config", config.to_str().unwrap()])
            .env_remove("RUST_LOG")
            .env_remove("INSTALL_TOKEN")
            .env_remove("LATTICE_VK_TOKEN_MAX")
            .env("NO_COLOR", "1")
            .envs(envs.iter().copied())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    ))
}

/// Binds `addrs` in the test for as long as the guard lives: a bridge that
/// tried to listen on one of them could not, and would log the bind attempt.
fn hold(addrs: &[std::net::SocketAddr]) -> Vec<std::net::TcpListener> {
    addrs
        .iter()
        .map(|a| std::net::TcpListener::bind(a).unwrap())
        .collect()
}

/// Every listener and the control-plane task log a line when they start or
/// fail to bind; none may appear for a refused configuration. The warnings of the
/// configuration, which may name a listener, are not one of them.
fn assert_nothing_started(out: &Output) {
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let all: String = all
        .split_inclusive('\n')
        .filter(|l| !l.contains(" WARN latticeshield_bridge::config: "))
        .collect();
    for marker in [
        "metricas",
        "escuchando",
        "listener",
        "bind",
        "registered",
        "heartbeat",
        "in use",
    ] {
        assert!(!all.contains(marker), "started {marker:?}: {all}");
    }
}

/// Runs `latticeshield-bridge run` and requires it to exit within 15 s.
fn run_expect_exit(config: &Path, label: &str) -> Output {
    let mut k = spawn_bridge(config);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        if k.0.as_mut().unwrap().try_wait().unwrap().is_some() {
            return k.0.take().unwrap().wait_with_output().unwrap();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{label}: bridge kept running instead of refusing the configuration"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Writes a bridge config with a fresh default (ML-DSA-87) server key and `extra` TOML.
fn write_config(
    dir: &Path,
    extra: &str,
) -> (
    std::path::PathBuf,
    std::net::SocketAddr,
    std::net::SocketAddr,
) {
    write_config_with(dir, "", extra)
}

/// Same as `write_config`, passing `keygen_args` (space separated) to `keygen`.
fn write_config_with(
    dir: &Path,
    keygen_args: &str,
    extra: &str,
) -> (
    std::path::PathBuf,
    std::net::SocketAddr,
    std::net::SocketAddr,
) {
    let mut args = vec!["keygen", dir.to_str().unwrap()];
    args.extend(keygen_args.split_whitespace());
    let out = run(&args);
    assert_eq!(out.status.code(), Some(0));
    let (listen, metrics) = (free_addr(), free_addr());
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        format!(
            "[server]\nlisten_addr = \"{listen}\"\nbackend_addr = \"127.0.0.1:9\"\n\n\
             [crypto]\nsigning_key_path = \"{}\"\n\n[metrics]\nlisten_addr = \"{metrics}\"\n\n{extra}",
            dir.join("server.sk").display()
        ),
    )
    .unwrap();
    (config, listen, metrics)
}

#[test]
fn keygen_under_umask_000_still_writes_signing_key_0600() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().join("keys");
    // The umask change lives only in the child shell.
    let out = Command::new("sh")
        .arg("-c")
        .arg("umask 000 && exec \"$0\" keygen \"$1\"")
        .arg(BIN)
        .arg(&d)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(mode(&d.join("server.sk")), 0o600);
}

#[test]
fn printed_fingerprint_is_sha384_of_vk_file_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(&["keygen", dir.path().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    // Independent SHA-384 over the file bytes, computed here.
    use sha2::Digest as _;
    let bytes = std::fs::read(dir.path().join("server.vk")).unwrap();
    let hex: String = sha2::Sha384::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(hex.len(), 96);
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains(&format!("Fingerprint:    SHA-384:{hex}\n")),
        "{stdout}"
    );
}

#[test]
fn run_refuses_bad_verifying_key_files_and_binds_nothing() {
    let keys = tempfile::tempdir().unwrap();
    let raw = keys.path().join("raw.vk");
    std::fs::write(&raw, [7u8; 1952]).unwrap();
    let missing = keys.path().join("missing.vk");
    let bad = [(&raw, "missing header"), (&missing, "No such file")];
    for (kind, intro) in [
        ("auth", "no se pudo cargar la VK del cliente desde"),
        ("admin", "no se pudo cargar la VK del control plane desde"),
        ("cloud", "no se pudo cargar la VK del cloud desde"),
    ] {
        for (path, reason) in bad {
            let dir = tempfile::tempdir().unwrap();
            let admin = free_addr();
            let p = path.display();
            let extra = match kind {
                "auth" => format!("[auth]\nclient_vk_path = \"{p}\"\n"),
                "admin" => format!(
                    "[auth]\nrequire_client_auth = false\n\n[admin]\nenabled = true\n\
                     listen_addr = \"{admin}\"\ncontrol_plane_vk_path = \"{p}\"\n"
                ),
                _ => format!(
                    "[auth]\nrequire_client_auth = false\n\n[control_plane]\nenabled = true\n\
                     endpoint = \"http://{admin}\"\ncloud_vk_path = \"{p}\"\n"
                ),
            };
            let (config, listen, metrics) = write_config(dir.path(), &extra);
            let _held = hold(&[listen, metrics, admin]);
            let out = run_expect_exit(&config, &format!("{kind} {p}"));
            assert_nothing_started(&out);
            let stderr = String::from_utf8(out.stderr).unwrap();
            assert_eq!(out.status.code(), Some(1), "{kind} {p}: {stderr}");
            assert!(stderr.contains(&format!("{intro} {p}")), "{stderr}");
            assert_eq!(stderr.matches(&p.to_string()).count(), 1, "{stderr}");
            assert!(stderr.contains(reason), "{stderr}");
        }
    }
}

// ── T5: control-plane protocol v2 with the real binary ───────────────────────

const INSTALL_TOKEN: &str = "a token of at least 32 characters";

/// A reference cloud with a fresh ML-DSA-87 key and the path of its verifying key.
fn reference_cloud_in(dir: &Path) -> (std::sync::Arc<Cloud>, std::path::PathBuf) {
    let out = run(&["admin-keygen", dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    let own = keyfile::load_signing_key(&dir.join("admin.sk")).unwrap();
    let cloud = Cloud::new(vec![own], None);
    cloud.add_token(INSTALL_TOKEN, true);
    (cloud, dir.join("admin.vk"))
}

fn control_plane_toml(endpoint: &str, cloud_vk: &Path) -> String {
    format!(
        "[auth]\nrequire_client_auth = false\n\n[control_plane]\nenabled = true\n\
         endpoint = \"{endpoint}\"\nheartbeat_interval_secs = 5\ncloud_vk_path = \"{}\"\n",
        cloud_vk.display()
    )
}

/// Waits until `cloud` has received `n` requests, failing if the bridge exits first.
async fn wait_for_requests(bridge: &mut Killer, cloud: &Cloud, n: usize) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while cloud.exchanges().len() < n {
        if bridge.0.as_mut().unwrap().try_wait().unwrap().is_some() {
            let out = bridge.0.take().unwrap().wait_with_output().unwrap();
            panic!("bridge exited: {out:?}");
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{n} requests within 60 s: {:?}",
            cloud.exchanges()
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Kills the bridge, which must still run, and returns what it logged.
fn log_of(mut bridge: Killer) -> String {
    let mut child = bridge.0.take().unwrap();
    assert!(child.try_wait().unwrap().is_none(), "bridge must still run");
    child.kill().unwrap();
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(!stderr.contains("panicked"), "{stderr}");
    String::from_utf8(out.stdout).unwrap()
}

/// The real binary enrols with its token, sends heartbeats, runs a `Rotate` and acks it,
/// over plain HTTP to loopback and past any proxy of the environment.
#[tokio::test(flavor = "multi_thread")]
async fn run_with_control_plane_registers_and_executes_a_signed_command() {
    let dir = tempfile::tempdir().unwrap();
    let cloud_keys = tempfile::tempdir().unwrap();
    let (cloud, cloud_vk) = reference_cloud_in(cloud_keys.path());
    let endpoint = format!("http://{}", cloud.serve().await);
    let (config, _, _) = write_config(dir.path(), &control_plane_toml(&endpoint, &cloud_vk));
    let nowhere = format!("http://{}", free_addr());
    let mut bridge = spawn_bridge_env(
        &config,
        &[
            ("INSTALL_TOKEN", INSTALL_TOKEN),
            ("http_proxy", &nowhere),
            ("all_proxy", &nowhere),
        ],
    );
    wait_for_requests(&mut bridge, &cloud, 1).await;
    cloud.queue("agent-1", 1, "Rotate", serde_json::json!({}));
    wait_for_requests(&mut bridge, &cloud, 3).await;
    let log = log_of(bridge);
    assert!(log.contains("registered with control plane"), "{log}");
    assert_eq!(
        log.matches("BridgeCommand::Rotate executed").count(),
        1,
        "{log}"
    );
    assert!(!log.contains(INSTALL_TOKEN), "{log}");
    assert!(cloud.exchanges().iter().all(|e| e.verdict.is_ok()));
    let vk = keyfile::load_verifying_key(&dir.path().join("server.vk")).unwrap();
    assert_eq!(vk.algorithm().name(), "ML-DSA-87");
    let agent = cloud.agent("agent-1");
    use base64::Engine as _;
    let registered = base64::engine::general_purpose::STANDARD
        .decode(&agent.registration.key_file)
        .unwrap();
    assert_eq!(keyfile::decode_verifying_key(&registered).unwrap(), vk);
    assert_eq!(agent.registration.suites, ["p384-mlkem1024"]);
    assert_eq!(
        (agent.acked.len(), agent.acked[0].result.as_str()),
        (1, "done")
    );
}

/// A TLS front with the key exchange groups and host name a test chooses; it passes the
/// bytes on to a cloud.
struct TlsFront {
    port: u16,
    /// Its self-signed certificate (PEM).
    pem: String,
    /// Connections it got, whether or not their handshake succeeded.
    attempts: std::sync::Arc<AtomicUsize>,
    /// Key exchange of each completed handshake.
    groups: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

async fn tls_front(
    to: std::net::SocketAddr,
    kx_groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
    host: &str,
) -> TlsFront {
    use rustls::crypto::{aws_lc_rs, CryptoProvider};
    use std::sync::{Arc, Mutex};
    let cert = rcgen::generate_simple_self_signed(vec![host.to_string()]).unwrap();
    let private = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
    let provider = CryptoProvider {
        kx_groups: kx_groups.to_vec(),
        ..aws_lc_rs::default_provider()
    };
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], private)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front = TlsFront {
        port: listener.local_addr().unwrap().port(),
        pem: cert.cert.pem(),
        attempts: Arc::default(),
        groups: Arc::new(Mutex::new(Vec::new())),
    };
    let (attempts, groups) = (Arc::clone(&front.attempts), Arc::clone(&front.groups));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            attempts.fetch_add(1, Ordering::SeqCst);
            let (acceptor, groups) = (acceptor.clone(), Arc::clone(&groups));
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let group = tls.get_ref().1.negotiated_key_exchange_group().unwrap();
                groups.lock().unwrap().push(format!("{:?}", group.name()));
                let mut plain = tokio::net::TcpStream::connect(to).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut tls, &mut plain).await;
            });
        }
    });
    front
}

/// The real binary with `https://localhost:{port}` as its endpoint and `roots` (PEM) as
/// its only root certificates.
fn spawn_https_bridge(dir: &Path, port: u16, cloud_vk: &Path, roots: &str) -> Killer {
    let no_roots = dir.join("no-roots");
    std::fs::create_dir(&no_roots).unwrap();
    spawn_https_bridge_with(dir, port, cloud_vk, roots, &no_roots)
}

/// The same with the certificates of `roots_dir` too. Both variables are always set: the
/// bridge adds up what the two name, and the test process may have inherited either.
fn spawn_https_bridge_with(
    dir: &Path,
    port: u16,
    cloud_vk: &Path,
    roots: &str,
    roots_dir: &Path,
) -> Killer {
    let store = dir.join("system-roots");
    std::fs::write(&store, roots).unwrap();
    let endpoint = format!("https://localhost:{port}");
    let (config, _, _) = write_config(dir, &control_plane_toml(&endpoint, cloud_vk));
    spawn_bridge_env(
        &config,
        &[
            ("INSTALL_TOKEN", INSTALL_TOKEN),
            ("SSL_CERT_FILE", store.to_str().unwrap()),
            ("SSL_CERT_DIR", roots_dir.to_str().unwrap()),
            ("NO_PROXY", "localhost"),
        ],
    )
}

/// Each hybrid key exchange the client offers works with a server that has nothing else,
/// and a server that also has classical groups, and prefers them, gets a hybrid one.
#[tokio::test(flavor = "multi_thread")]
async fn control_plane_over_https_uses_a_hybrid_key_exchange() {
    use rustls::crypto::aws_lc_rs::kx_group::{
        SECP256R1, SECP256R1MLKEM768, SECP384R1, X25519, X25519MLKEM768,
    };
    for (offered, used) in [
        (&[X25519MLKEM768][..], "X25519MLKEM768"),
        (&[SECP256R1MLKEM768], "secp256r1MLKEM768"),
        (
            &[X25519, SECP384R1, SECP256R1, X25519MLKEM768],
            "X25519MLKEM768",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let cloud_keys = tempfile::tempdir().unwrap();
        let (cloud, cloud_vk) = reference_cloud_in(cloud_keys.path());
        let front = tls_front(cloud.serve().await, offered, "localhost").await;
        let mut bridge = spawn_https_bridge(dir.path(), front.port, &cloud_vk, &front.pem);
        wait_for_requests(&mut bridge, &cloud, 2).await;
        log_of(bridge);
        assert!(cloud.exchanges().iter().all(|e| e.verdict.is_ok()));
        let groups = front.groups.lock().unwrap();
        assert!(!groups.is_empty());
        assert!(groups.iter().all(|g| g == used), "{used}: {groups:?}");
    }
}

/// Starts a bridge against a front it must refuse, waits for its second attempt and
/// returns its log: no request reached the cloud, and the bridge only retries.
async fn refused_front(
    kx_groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
    host: &str,
    trusted: bool,
) -> String {
    let dir = tempfile::tempdir().unwrap();
    let cloud_keys = tempfile::tempdir().unwrap();
    let (cloud, cloud_vk) = reference_cloud_in(cloud_keys.path());
    let front = tls_front(cloud.serve().await, kx_groups, host).await;
    let roots = if trusted {
        front.pem.clone()
    } else {
        // Another authority, with a name of its own.
        let mut other = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        other
            .distinguished_name
            .push(rcgen::DnType::CommonName, "another authority");
        let key = rcgen::KeyPair::generate().unwrap();
        other.self_signed(&key).unwrap().pem()
    };
    let bridge = spawn_https_bridge(dir.path(), front.port, &cloud_vk, &roots);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while front.attempts.load(Ordering::SeqCst) < 2 {
        assert!(
            std::time::Instant::now() < deadline,
            "no second attempt within 60 s: {}",
            log_of(bridge)
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let log = log_of(bridge);
    assert!(cloud.exchanges().is_empty(), "{log}");
    assert!(!log.contains("registered with control plane"), "{log}");
    assert!(log.contains("; will register again retry_in_ms="), "{log}");
    log
}

/// A server with only classical key exchanges is refused in the TLS handshake.
#[tokio::test(flavor = "multi_thread")]
async fn control_plane_server_without_a_hybrid_key_exchange_is_refused() {
    use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519};
    let log = refused_front(&[X25519, SECP256R1, SECP384R1], "localhost", true).await;
    assert!(
        log.contains(
            "registration failed: TLS handshake refused: the server must support TLS 1.3 with \
             a hybrid post-quantum key exchange (X25519MLKEM768 or SecP256r1MLKEM768): "
        ),
        "{log}"
    );
}

/// The certificate is verified against the store of the system, for the host name of the
/// endpoint.
#[tokio::test(flavor = "multi_thread")]
async fn control_plane_server_with_a_wrong_certificate_is_refused() {
    use rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
    for (host, trusted, reason) in [
        (
            "localhost",
            false,
            "invalid peer certificate: UnknownIssuer",
        ),
        (
            "other.example",
            true,
            "invalid peer certificate: certificate not valid for name \"localhost\"",
        ),
    ] {
        let log = refused_front(&[X25519MLKEM768], host, trusted).await;
        assert!(log.contains(reason), "{reason}: {log}");
        assert!(!log.contains("must support TLS 1.3"), "{log}");
    }
}

/// Without any usable root certificate the control plane does not start, and says why;
/// the proxy does.
#[test]
fn control_plane_without_system_roots_does_not_start() {
    use std::io::BufRead as _;
    let dir = tempfile::tempdir().unwrap();
    let cloud_keys = tempfile::tempdir().unwrap();
    let out = run(&["admin-keygen", cloud_keys.path().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    let cloud_vk = cloud_keys.path().join("admin.vk");
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let mut bridge = spawn_https_bridge(dir.path(), port, &cloud_vk, "");
    let stdout = bridge.0.as_mut().unwrap().stdout.take().unwrap();
    let (lines_tx, lines) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
        {
            let _ = lines_tx.send(line);
        }
    });
    let line = loop {
        let line = lines
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("a line about the control plane within 30 s");
        if line.contains("latticeshield_bridge::control_plane: ") {
            break line;
        }
    };
    assert!(
        line.contains(
            "ERROR latticeshield_bridge::control_plane: control plane not started: no usable \
             root certificate in the system's store"
        ),
        "{line}"
    );
    assert!(
        bridge.0.as_mut().unwrap().try_wait().unwrap().is_none(),
        "the proxy must still run"
    );
    server.set_nonblocking(true).unwrap();
    assert!(server.accept().is_err(), "nothing was sent");
}

/// A part of the certificate store that cannot be read is reported; the rest still counts.
#[tokio::test(flavor = "multi_thread")]
async fn control_plane_reports_roots_it_could_not_load() {
    use rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
    let dir = tempfile::tempdir().unwrap();
    let cloud_keys = tempfile::tempdir().unwrap();
    let (cloud, cloud_vk) = reference_cloud_in(cloud_keys.path());
    let front = tls_front(cloud.serve().await, &[X25519MLKEM768], "localhost").await;
    let missing = dir.path().join("missing-roots");
    let mut bridge =
        spawn_https_bridge_with(dir.path(), front.port, &cloud_vk, &front.pem, &missing);
    wait_for_requests(&mut bridge, &cloud, 1).await;
    let log = log_of(bridge);
    let warnings: Vec<&str> = log
        .lines()
        .filter(|l| {
            l.contains(
                "WARN latticeshield_bridge::control_plane: control plane: part of the \
                 certificate store could not be loaded",
            )
        })
        .collect();
    assert_eq!(warnings.len(), 1, "{log}");
    assert!(warnings[0].contains("missing-roots"), "{log}");
}

/// A redirect from HTTPS to plain HTTP is not followed: the other host sees nothing, the
/// bridge logs the status and tries the configured endpoint again.
#[tokio::test(flavor = "multi_thread")]
async fn control_plane_redirect_from_https_to_http_is_not_followed() {
    use rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
    let dir = tempfile::tempdir().unwrap();
    let cloud_keys = tempfile::tempdir().unwrap();
    let (cloud, cloud_vk) = reference_cloud_in(cloud_keys.path());
    let plain = Cloud::new(Vec::new(), None);
    let location = format!("http://{}/api/v2/agents/register", plain.serve().await);
    cloud.tamper(move |_, r| {
        r.status = 307;
        r.location = Some(location.clone());
    });
    let front = tls_front(cloud.serve().await, &[X25519MLKEM768], "localhost").await;
    let mut bridge = spawn_https_bridge(dir.path(), front.port, &cloud_vk, &front.pem);
    wait_for_requests(&mut bridge, &cloud, 2).await;
    let log = log_of(bridge);
    assert!(log.contains("answered HTTP 307"), "{log}");
    assert!(!log.contains("registered with control plane"), "{log}");
    assert!(plain.exchanges().is_empty());
}

/// Each refused setting stops the real binary before anything starts.
#[test]
fn run_refuses_an_unsafe_control_plane_configuration() {
    let keys = tempfile::tempdir().unwrap();
    let out = run(&["admin-keygen", keys.path().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    let cloud_vk = keys.path().join("admin.vk");
    for (endpoint, extra, message) in [
        (
            "http://localhost.evil.example",
            "",
            "Error: control_plane.endpoint must use https; plain http is accepted only to localhost, 127.0.0.0/8 or [::1]\n",
        ),
        (
            "https://user:hunter2@cp.example.com",
            "",
            "Error: control_plane.endpoint must not contain a user name, a password, a query or a fragment\n",
        ),
        (
            "https://cp.example.com",
            "install_token = \"short\"\n",
            "Error: the control-plane install token ([control_plane].install_token or $INSTALL_TOKEN) must have at least 32 characters\n",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let toml = control_plane_toml(endpoint, &cloud_vk) + extra;
        let (config, listen, metrics) = write_config(dir.path(), &toml);
        let _held = hold(&[listen, metrics]);
        let out = run_expect_exit(&config, endpoint);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert_eq!(String::from_utf8_lossy(&out.stderr), message);
        assert_nothing_started(&out);
    }
}

// ── T4.3f: the cloud verifying key is mandatory with the control plane ───────

#[test]
fn run_with_control_plane_without_cloud_vk_exits_1_and_starts_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let cloud = free_addr();
    let extra = format!(
        "[auth]\nrequire_client_auth = false\n\n[control_plane]\nenabled = true\n\
         endpoint = \"http://{cloud}\"\n"
    );
    let (config, listen, metrics) = write_config(dir.path(), &extra);
    let _held = hold(&[listen, metrics, cloud]);
    let out = run_expect_exit(&config, "control plane without cloud_vk_path");
    assert_nothing_started(&out);
    let stderr = String::from_utf8(out.stderr.clone()).unwrap();
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr
            .contains("control_plane.cloud_vk_path must be set when control_plane.enabled = true"),
        "{stderr}"
    );
    assert!(
        stderr.contains("Hint: pide la VK v2 del cloud (archivo .vk) a LatticeShield Cloud"),
        "{stderr}"
    );
}

/// Waits until the bridge accepts TCP on `listen`, failing if it exits first.
fn wait_listening(bridge: &mut Killer, listen: std::net::SocketAddr, label: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while std::net::TcpStream::connect(listen).is_err() {
        if bridge.0.as_mut().unwrap().try_wait().unwrap().is_some() {
            let out = bridge.0.take().unwrap().wait_with_output().unwrap();
            panic!("{label}: bridge exited: {out:?}");
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{label}: not listening within 15 s"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[test]
fn run_with_control_plane_disabled_ignores_stale_or_missing_cloud_vk() {
    for stale in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let cloud_line = if stale {
            format!(
                "cloud_vk_path = \"{}\"\n",
                dir.path().join("gone.vk").display()
            )
        } else {
            String::new()
        };
        let extra = format!(
            "[auth]\nrequire_client_auth = false\n\n[control_plane]\nenabled = false\n{cloud_line}"
        );
        let (config, listen, _) = write_config(dir.path(), &extra);
        let mut bridge = spawn_bridge(&config);
        wait_listening(&mut bridge, listen, &format!("stale={stale}"));
    }
}

/// The real binary with the default configuration (ML-DSA-87 key from the default
/// `keygen`, default `allowed_suites`) serves suite 0x0002 to a v2 client.
#[tokio::test(flavor = "multi_thread")]
async fn default_bridge_serves_suite_0x0002_with_ml_dsa_87_key() {
    use latticeshield_crypto::handshake_v2::ClientConfig;
    use latticeshield_crypto::suite::DEFAULT_ALLOWED_SUITES;
    use latticeshield_crypto::transport;

    let dir = tempfile::tempdir().unwrap();
    let (config, listen, _) = write_config(dir.path(), "[auth]\nrequire_client_auth = false\n");
    let mut bridge = spawn_bridge(&config);
    wait_listening(&mut bridge, listen, "default bridge");

    let vk = keyfile::load_verifying_key(&dir.path().join("server.vk")).unwrap();
    assert_eq!(vk.algorithm().name(), "ML-DSA-87");
    let cfg = ClientConfig::new(DEFAULT_ALLOWED_SUITES.to_vec(), vk, None).unwrap();
    let mut stream = tokio::net::TcpStream::connect(listen).await.unwrap();
    let est = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        transport::client_handshake(&mut stream, &cfg, &mut rand_core::OsRng, 65536),
    )
    .await
    .expect("handshake within 15 s")
    .expect("v2 handshake with the real bridge");
    assert_eq!(est.suite.wire_id(), 0x0002);
    assert!(
        bridge.0.as_mut().unwrap().try_wait().unwrap().is_none(),
        "bridge must still run"
    );
}

// ── T4.3h: warnings of the configuration reach the log ───────────────────────

const AUTH_OFF_WARNING: &str = "client_auth_enabled=false: mutual authentication is disabled; any client can connect without a verifying key";

/// The WARN lines the configuration logged on stdout (the bridge's log stream),
/// without timestamp and target.
fn config_warnings(out: &Output) -> Vec<String> {
    String::from_utf8(out.stdout.clone())
        .unwrap()
        .lines()
        .filter_map(|l| l.split_once("  WARN latticeshield_bridge::config: "))
        .map(|(_, message)| message.to_string())
        .collect()
}

/// Waits until the listener on `addr` has accepted and closed a connection that
/// does not speak its protocol, so everything it logs when it starts is written.
fn wait_serving(addr: std::net::SocketAddr) {
    use std::io::{Read, Write};
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let mut s = loop {
        match std::net::TcpStream::connect(addr) {
            Ok(s) => break s,
            Err(e) => assert!(std::time::Instant::now() < deadline, "{addr}: {e}"),
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    s.set_read_timeout(Some(std::time::Duration::from_secs(15)))
        .unwrap();
    s.write_all(&[0xAB; 64]).unwrap();
    match s.read_to_end(&mut Vec::new()) {
        Ok(_) => {}
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset, "{addr}"),
    }
}

/// Starts the bridge, waits until it listens (and `also` serves), kills it and
/// returns its output.
fn output_once_listening(
    dir: &Path,
    extra: &str,
    envs: &[(&str, &str)],
    also: Option<std::net::SocketAddr>,
    label: &str,
) -> Output {
    let (config, listen, _) = write_config(dir, extra);
    let mut bridge = spawn_bridge_env(&config, envs);
    wait_listening(&mut bridge, listen, label);
    if let Some(addr) = also {
        wait_serving(addr);
    }
    let mut child = bridge.0.take().unwrap();
    child.kill().unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn auth_off_logs_exactly_one_startup_warning() {
    for envs in [&[][..], &[("RUST_LOG", "warn")]] {
        let dir = tempfile::tempdir().unwrap();
        let extra = "[auth]\nrequire_client_auth = false\n";
        let out = output_once_listening(dir.path(), extra, envs, None, "auth off");
        assert_eq!(config_warnings(&out), [AUTH_OFF_WARNING], "{envs:?}");
    }
}

/// With client authentication on, each other configuration warning is logged
/// exactly once when its setting asks for it, and none otherwise.
#[test]
fn auth_on_logs_only_the_warnings_the_configuration_asks_for() {
    let keys = tempfile::tempdir().unwrap();
    let out = run(&["admin-keygen", keys.path().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    let vk = keys.path().join("admin.vk").display().to_string();
    let control_plane = format!(
        "[control_plane]\nenabled = true\nendpoint = \"http://{}\"\ncloud_vk_path = \"{vk}\"\n",
        free_addr()
    );
    let tls = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let (cert, key) = (keys.path().join("ws-cert"), keys.path().join("ws-private"));
    std::fs::write(&cert, tls.cert.pem()).unwrap();
    std::fs::write(&key, tls.key_pair.serialize_pem()).unwrap();
    let ws_addr = free_addr();
    let websocket = format!(
        "[websocket]\nenabled = true\nlisten_addr = \"{ws_addr}\"\ncert_path = \"{}\"\nkey_path = \"{}\"\n",
        cert.display(),
        key.display()
    );
    let token_in_toml =
        format!("{control_plane}install_token = \"t0ken in the file, 32 characters\"\n");
    // (extra TOML, environment, expected warnings)
    type Case<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a [&'a str]);
    let cases: [Case; 7] = [
        ("", &[], &[]),
        // The environment takes over a token left in the file: no warning.
        (&token_in_toml, &[("INSTALL_TOKEN", "t0ken of the environment, 32 chars")], &[]),
        (
            &token_in_toml,
            &[],
            &["install_token is set in TOML config — in production, use the $INSTALL_TOKEN env var instead to avoid credentials in config files"],
        ),
        (
            &control_plane,
            &[],
            &["control_plane.install_token is not set — the cloud accepts this bridge only if its key is already enrolled"],
        ),
        (
            &websocket,
            &[],
            &["websocket.allowed_origins is empty — origin validation is disabled (development mode)"],
        ),
        (
            "",
            &[("LATTICE_VK_TOKEN_MAX", "0")],
            &["LATTICE_VK_TOKEN_MAX=0 is invalid — using default 1000"],
        ),
        (
            "",
            &[("LATTICE_VK_TOKEN_MAX", "many")],
            &["LATTICE_VK_TOKEN_MAX=\"many\" is not a valid usize — using default 1000"],
        ),
    ];
    for (extra, envs, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let extra = format!("[auth]\nclient_vk_path = \"{vk}\"\n\n{extra}");
        let label = format!("{extra} {envs:?}");
        let ws = extra.contains("[websocket]").then_some(ws_addr);
        let out = output_once_listening(dir.path(), &extra, envs, ws, &label);
        assert_eq!(config_warnings(&out), expected, "{label}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        for e in expected {
            assert_eq!(stdout.matches(e).count(), 1, "{label}: {stdout}");
        }
        assert!(!stdout.contains("t0ken"), "token in the log: {stdout}");
    }
}

/// `[logging].level` decides what reaches the log, warnings of the configuration
/// included: `warn` shows the auth-off line and nothing else, `error` nothing.
#[test]
fn logging_level_of_the_config_filters_the_startup_log() {
    for (level, expected) in [("warn", &[AUTH_OFF_WARNING][..]), ("error", &[])] {
        let dir = tempfile::tempdir().unwrap();
        let extra =
            format!("[auth]\nrequire_client_auth = false\n\n[logging]\nlevel = \"{level}\"\n");
        let out = output_once_listening(dir.path(), &extra, &[], None, level);
        assert_eq!(config_warnings(&out), expected, "{level}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert_eq!(stdout.lines().count(), expected.len(), "{level}: {stdout}");
        assert_eq!(String::from_utf8(out.stderr).unwrap(), "", "{level}");
    }
}

/// A configuration error still stops the bridge with its message before any
/// listener, and does not swallow a warning found before it.
#[test]
fn config_error_exits_1_and_keeps_the_warnings_before_it() {
    let dir = tempfile::tempdir().unwrap();
    let extra = "[auth]\nrequire_client_auth = false\n\n[websocket]\nenabled = true\n";
    let (config, listen, metrics) = write_config(dir.path(), extra);
    let _held = hold(&[listen, metrics]);
    let out = run_expect_exit(&config, "websocket without cert_path");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "Error: websocket.cert_path must be set when websocket.enabled = true\n"
    );
    assert_nothing_started(&out);
    assert_eq!(config_warnings(&out), [AUTH_OFF_WARNING]);
}

// ── T4.4h: [websocket].require_client_auth ───────────────────────────────────

const WS_AUTH_OFF_WARNING: &str = "websocket.require_client_auth=false: browser (WebSocket) clients are accepted without a client key; the other listeners are not affected";

/// Instead of `AUTH_OFF_WARNING` when WebSocket requires the key `[auth]` does not.
const TCP_AUTH_OFF_WARNING: &str = "auth.require_client_auth=false: native (TCP) clients are accepted without a client key; the WebSocket listener still requires one (websocket.require_client_auth=true)";

/// An enabled `[websocket]` section on `addr` (last section of the TOML, so more
/// settings can follow) and the root store that trusts its certificate.
fn websocket_section(dir: &Path, addr: std::net::SocketAddr) -> (String, rustls::RootCertStore) {
    let tls = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let (cert, private) = (dir.join("ws-cert"), dir.join("ws-private"));
    std::fs::write(&cert, tls.cert.pem()).unwrap();
    std::fs::write(&private, tls.key_pair.serialize_pem()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(tls.cert.der().clone()).unwrap();
    let toml = format!(
        "[websocket]\nenabled = true\nlisten_addr = \"{addr}\"\ncert_path = \"{}\"\nkey_path = \"{}\"\n\
         allowed_origins = [\"https://app.example.com\"]\n",
        cert.display(),
        private.display()
    );
    (toml, roots)
}

/// Generates a key pair in `dir` and returns the paths of its two files.
fn key_pair(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let out = run(&["admin-keygen", dir.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    (dir.join("admin.sk"), dir.join("admin.vk"))
}

/// Each warning appears once and only when it is true: the WebSocket one when the
/// switch is off on an enabled listener, the general one when no data listener
/// requires a key and the TCP one when only WebSocket does. With the listener
/// disabled the switch has no effect.
#[test]
fn auth_warnings_match_what_each_listener_requires() {
    let keys = tempfile::tempdir().unwrap();
    let vk = key_pair(keys.path()).1.display().to_string();
    let on = format!("[auth]\nclient_vk_path = \"{vk}\"\n");
    let on_explicit = format!("{on}require_client_auth = true\n");
    let off = "[auth]\nrequire_client_auth = false\n".to_string();
    let off_with_vk = format!("{off}client_vk_path = \"{vk}\"\n");
    let (yes, no) = (
        "require_client_auth = true\n",
        "require_client_auth = false\n",
    );
    // ([auth], WebSocket enabled, switch, expected warnings)
    let cases: [(&str, bool, &str, &[&str]); 13] = [
        (&on, true, "", &[]),
        (&on, true, yes, &[]),
        (&on, true, no, &[WS_AUTH_OFF_WARNING]),
        (&on, false, no, &[]),
        (&on_explicit, true, "", &[]),
        (&on_explicit, true, no, &[WS_AUTH_OFF_WARNING]),
        (&off, true, "", &[AUTH_OFF_WARNING]),
        (&off_with_vk, true, "", &[AUTH_OFF_WARNING]),
        (&off, true, no, &[AUTH_OFF_WARNING, WS_AUTH_OFF_WARNING]),
        (&off_with_vk, true, yes, &[TCP_AUTH_OFF_WARNING]),
        (&off_with_vk, false, yes, &[AUTH_OFF_WARNING]),
        (&off, false, no, &[AUTH_OFF_WARNING]),
        // No accepted client key, but nothing to require it on.
        (&off, false, yes, &[AUTH_OFF_WARNING]),
    ];
    for (auth, enabled, switch, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let ws_addr = free_addr();
        let ws = if enabled {
            websocket_section(dir.path(), ws_addr).0
        } else {
            "[websocket]\n".to_string()
        };
        let extra = format!("{auth}\n{ws}{switch}");
        let also = enabled.then_some(ws_addr);
        let out = output_once_listening(dir.path(), &extra, &[], also, &extra);
        assert_eq!(config_warnings(&out), expected, "{extra}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        for warning in [AUTH_OFF_WARNING, WS_AUTH_OFF_WARNING, TCP_AUTH_OFF_WARNING] {
            assert_eq!(
                stdout.matches(warning).count(),
                usize::from(expected.contains(&warning)),
                "{extra}: {stdout}"
            );
        }
    }
}

/// Requiring a client key on WebSocket without a usable accepted key stops the
/// bridge before any listener.
#[test]
fn websocket_auth_on_without_an_accepted_key_stops_startup() {
    let keys = tempfile::tempdir().unwrap();
    let missing = keys.path().join("missing.vk");
    let cases = [
        (
            String::new(),
            "Error: [websocket] require_client_auth = true but [auth].client_vk_path is not set. \
             Configure [auth].client_vk_path or set [websocket].require_client_auth = false to opt out.\n"
                .to_string(),
        ),
        (
            format!("client_vk_path = \"{}\"\n", missing.display()),
            format!(
                "Error: no se pudo cargar la VK del cliente desde {}: No such file or directory (os error 2)\n\
                 Hint: distribuye la VK del cliente en la ruta configurada en [auth].client_vk_path.\n",
                missing.display()
            ),
        ),
    ];
    for (vk_line, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let ws_addr = free_addr();
        let (ws, _) = websocket_section(dir.path(), ws_addr);
        let rest = format!("[auth]\nrequire_client_auth = false\n{vk_line}\n{ws}");
        // The WebSocket rule is the only cause: without it the same file starts, and
        // never reads the key file.
        for switch in ["", "require_client_auth = false\n"] {
            let extra = format!("{rest}{switch}");
            let control = tempfile::tempdir().unwrap();
            output_once_listening(control.path(), &extra, &[], Some(ws_addr), &extra);
        }
        let extra = format!("{rest}require_client_auth = true\n");
        let (config, listen, metrics) = write_config(dir.path(), &extra);
        let _held = hold(&[listen, metrics, ws_addr]);
        let out = run_expect_exit(&config, &extra);
        assert_eq!(String::from_utf8_lossy(&out.stderr), expected);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert_nothing_started(&out);
        assert_eq!(config_warnings(&out), [TCP_AUTH_OFF_WARNING]);
    }
}

use latticeshield_crypto::channel::FrameResult;
use latticeshield_crypto::handshake_v2::{ClientConfig, ClientHandshake, HandshakeError};
use latticeshield_crypto::transport::{self, TransportError};
use latticeshield_crypto::wire::{ErrorReason, ServerHello};
use rand_core::OsRng;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

trait Duplex: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Duplex for T {}

async fn within<F: std::future::Future>(what: &str, f: F) -> F::Output {
    tokio::time::timeout(std::time::Duration::from_secs(15), f)
        .await
        .unwrap_or_else(|_| panic!("{what}: not done within 15 s"))
}

/// Connects to `addr`: a WSS client trusting `wss`, or plain TCP without it.
async fn connect(
    addr: std::net::SocketAddr,
    wss: Option<&rustls::RootCertStore>,
) -> Box<dyn Duplex> {
    let tcp = within("connect", tokio::net::TcpStream::connect(addr))
        .await
        .unwrap();
    let Some(roots) = wss else {
        return Box::new(tcp);
    };
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls_config));
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = within("TLS", connector.connect(name, tcp)).await.unwrap();
    use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
    let mut request = "wss://localhost/".into_client_request().unwrap();
    request
        .headers_mut()
        .insert("Origin", "https://app.example.com".parse().unwrap());
    let (ws, _) = within("upgrade", tokio_tungstenite::client_async(request, tls))
        .await
        .unwrap();
    Box::new(latticeshield_bridge::ws::WsStream::new(ws))
}

/// A client session: the established channel and its stream.
struct ClientSession {
    stream: Box<dyn Duplex>,
    est: latticeshield_crypto::transport::Established,
}

impl ClientSession {
    async fn open(
        mut stream: Box<dyn Duplex>,
        cfg: &ClientConfig,
        label: &str,
    ) -> Result<Self, TransportError> {
        let mut rng = OsRng;
        let handshake = transport::client_handshake(&mut stream, cfg, &mut rng, 65536);
        let est = within(label, handshake).await?;
        Ok(Self { stream, est })
    }

    async fn write(&mut self, data: &[u8], label: &str) {
        let write = self.est.channel.write_frame(&mut self.stream, data);
        within(label, write).await.unwrap();
    }

    async fn read(&mut self, label: &str) -> FrameResult {
        within(label, self.est.channel.read_frame(&mut self.stream))
            .await
            .unwrap()
    }

    /// Sends data and requires the backend's echo of it.
    async fn echo(&mut self, label: &str) {
        let payload = vec![0x5A; 3000];
        self.write(&payload, label).await;
        let mut echoed = Vec::new();
        while echoed.len() < payload.len() {
            match self.read(label).await {
                FrameResult::Data(d) => echoed.extend_from_slice(&d),
                FrameResult::KeyRotate(_) => panic!("{label}: unexpected rotation"),
                FrameResult::End => panic!("{label}: unexpected END"),
            }
        }
        assert_eq!(echoed, payload, "{label}");
    }
}

/// Closes the client's sending side and returns what the bridge still sent until
/// it closed too, which it does after it logged and counted the session.
async fn close(mut stream: Box<dyn Duplex>, label: &str) -> Vec<u8> {
    let _ = within(label, stream.shutdown()).await;
    drain(&mut stream, label).await
}

/// Everything the bridge sends until it closes the connection.
async fn drain(stream: &mut Box<dyn Duplex>, label: &str) -> Vec<u8> {
    let mut rest = Vec::new();
    // A WebSocket peer that goes away without a closing frame is an error.
    let _ = within(label, stream.read_to_end(&mut rest)).await;
    rest
}

/// Runs the handshake up to the server hello, which must carry the listener's
/// rule. Returns the client's authentication message: a client that holds a key
/// makes one only when asked.
async fn hello(
    stream: &mut Box<dyn Duplex>,
    keyed: &ClientConfig,
    requires: bool,
    label: &str,
) -> Option<Vec<u8>> {
    let (hello, m1) = ClientHandshake::start(keyed, &mut OsRng).unwrap();
    within(label, stream.write_all(&m1)).await.unwrap();
    within(label, stream.flush()).await.unwrap();
    let m2 = within(label, transport::read_handshake_frame(stream))
        .await
        .unwrap();
    assert_eq!(
        ServerHello::decode(&m2).unwrap().client_auth_required,
        requires,
        "{label}"
    );
    let client_auth = hello.finish(&m2, &mut OsRng).unwrap().client_auth;
    assert_eq!(client_auth.is_some(), requires, "{label}");
    client_auth
}

/// A client without a key is refused for that reason and nothing is exchanged.
async fn assert_keyless_refused(stream: Box<dyn Duplex>, cfg: &ClientConfig, label: &str) {
    let mut stream = stream;
    let mut rng = OsRng;
    let handshake = transport::client_handshake(&mut stream, cfg, &mut rng, 65536);
    let Err(TransportError::Handshake(e)) = within(label, handshake).await else {
        panic!("{label}: expected a refusal");
    };
    assert!(
        matches!(e, HandshakeError::ClientAuthUnavailable),
        "{label}: {e:?}"
    );
    assert_eq!(e.error_reason(), Some(ErrorReason::ClientAuthRequired));
    assert!(drain(&mut stream, label).await.is_empty(), "{label}");
}

/// A client whose key is not the accepted one gets only the error frame of a
/// failed client authentication.
async fn assert_other_key_refused(stream: Box<dyn Duplex>, cfg: &ClientConfig, label: &str) {
    let mut stream = stream;
    let m3 = hello(&mut stream, cfg, true, label).await.unwrap();
    within(label, stream.write_all(&m3)).await.unwrap();
    within(label, stream.flush()).await.unwrap();
    let expected = HandshakeError::ClientAuthenticationFailed.error_frame();
    assert_eq!(Some(drain(&mut stream, label).await), expected, "{label}");
}

/// The value of a counter in the metrics page (0 if absent).
async fn total(metrics: std::net::SocketAddr, name: &str) -> u64 {
    let mut http = connect(metrics, None).await;
    let request = b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    within("metrics", http.write_all(request)).await.unwrap();
    let page = String::from_utf8(drain(&mut http, "metrics").await).unwrap();
    page.lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .map_or(0, |v| v.parse().unwrap())
}

/// The totals of connections and channel errors in the metrics page.
async fn totals(metrics: std::net::SocketAddr) -> (u64, u64) {
    (
        total(metrics, "latticeshield_connections_total").await,
        total(metrics, "latticeshield_channel_errors_total").await,
    )
}

/// The real bridge with the TCP, WebSocket and admin listeners on: checks on each
/// one what the server hello asks for and what a client gets without a key, with
/// the accepted key and with another one, before and after an admin rotation, and
/// what the bridge counted and logged for each listener.
async fn assert_listener_rules(auth: &str, switch: &str, tcp_requires: bool, ws_requires: bool) {
    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    let relayed = std::sync::Arc::new(AtomicUsize::new(0));
    let counter = std::sync::Arc::clone(&relayed);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = backend.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let (client_sk, client_vk) = key_pair(&dir.path().join("client"));
    let (other_sk, _) = key_pair(&dir.path().join("other"));
    let (admin_sk, admin_vk) = key_pair(&dir.path().join("control-plane"));
    let (ws_addr, admin_addr) = (free_addr(), free_addr());
    let (ws, roots) = websocket_section(dir.path(), ws_addr);
    let extra = format!(
        "[auth]\n{auth}client_vk_path = \"{}\"\n\n[admin]\nenabled = true\nlisten_addr = \"{admin_addr}\"\n\
         control_plane_vk_path = \"{}\"\nrate_limit_per_second = 1000\n\n{ws}{switch}",
        client_vk.display(),
        admin_vk.display()
    );
    let (config, listen, metrics) = write_config(dir.path(), &extra);
    let toml = std::fs::read_to_string(&config).unwrap();
    let backend_line = format!("backend_addr = \"{backend_addr}\"");
    std::fs::write(
        &config,
        toml.replace("backend_addr = \"127.0.0.1:9\"", &backend_line),
    )
    .unwrap();
    let mut bridge = spawn_bridge(&config);
    wait_listening(&mut bridge, listen, &extra);
    for addr in [listen, ws_addr, admin_addr] {
        wait_serving(addr);
    }
    // Two connections on TCP and one on admin that are not a handshake; the one on
    // WebSocket does not get past TLS.
    within("startup connections", async {
        while totals(metrics).await != (2, 3) {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await;

    let client = |key: Option<&Path>| {
        let vk = keyfile::load_verifying_key(&dir.path().join("server.vk")).unwrap();
        let key = key.map(|path| keyfile::load_signing_key(path).unwrap());
        let suites = latticeshield_crypto::suite::DEFAULT_ALLOWED_SUITES.to_vec();
        ClientConfig::new(suites, vk, key).unwrap()
    };
    let keyless = client(None);
    let accepted = client(Some(&client_sk));
    let other = client(Some(&other_sk));
    let control_plane = client(Some(&admin_sk));
    let data_listeners = [
        ("tcp", listen, None, tcp_requires),
        ("ws", ws_addr, Some(&roots), ws_requires),
    ];

    for round in ["before the rotation", "after the rotation"] {
        for (name, addr, wss, requires) in data_listeners {
            let label = format!("{name} {round}: {extra}");
            let before = totals(metrics).await;
            let relayed_before = relayed.load(Ordering::SeqCst);

            let mut stream = connect(addr, wss).await;
            hello(&mut stream, &accepted, requires, &label).await;
            assert!(close(stream, &label).await.is_empty(), "{label}");

            // Any client is served where no key is required.
            let mut served = vec![("accepted key", &accepted)];
            if requires {
                assert_keyless_refused(connect(addr, wss).await, &keyless, &label).await;
                assert_other_key_refused(connect(addr, wss).await, &other, &label).await;
            } else {
                served.extend([("no key", &keyless), ("other key", &other)]);
            }
            for (who, cfg) in &served {
                let label = format!("{who}, {label}");
                let mut session = ClientSession::open(connect(addr, wss).await, cfg, &label)
                    .await
                    .unwrap_or_else(|e| panic!("{label}: {e}"));
                session.echo(&label).await;
                assert!(close(session.stream, &label).await.is_empty(), "{label}");
            }
            assert_eq!(
                relayed.load(Ordering::SeqCst) - relayed_before,
                served.len(),
                "{label}"
            );
            // The hello check, which never finishes its handshake, and the three
            // clients; the refused ones are errors too.
            let errors = if requires { 3 } else { 1 };
            assert_eq!(
                totals(metrics).await,
                (before.0 + 4, before.1 + errors),
                "{label}"
            );
        }

        // The control plane's listener takes neither no key nor the data client's.
        let label = format!("admin {round}: {extra}");
        assert_keyless_refused(connect(admin_addr, None).await, &keyless, &label).await;
        assert_other_key_refused(connect(admin_addr, None).await, &accepted, &label).await;

        if round == "before the rotation" {
            let mut live = Vec::new();
            for (name, addr, wss, _) in data_listeners {
                let mut session = ClientSession::open(connect(addr, wss).await, &accepted, name)
                    .await
                    .unwrap();
                session.echo(name).await;
                live.push((name, session));
            }
            let mut admin =
                ClientSession::open(connect(admin_addr, None).await, &control_plane, &label)
                    .await
                    .unwrap();
            admin.write(br#"{"seq":1,"cmd":"Rotate"}"#, &label).await;
            let FrameResult::Data(answer) = admin.read(&label).await else {
                panic!("{label}: expected the answer to Rotate");
            };
            assert_eq!(answer, br#"{"type":"Rotated","count":2}"#, "{label}");
            for (name, mut session) in live {
                let rotated = session.read(name).await;
                assert!(matches!(rotated, FrameResult::KeyRotate(_)), "{name}");
                session.echo(name).await;
                // Only the TCP listener carries a half-close: the backend sees the END as
                // an EOF, closes, and its own end comes back as an END.
                let end = session.est.channel.send_end(&mut session.stream);
                within(name, end).await.unwrap();
                let read = session.est.channel.read_frame(&mut session.stream);
                let last = within(name, read).await;
                let ended = matches!(last, Ok(FrameResult::End));
                assert_eq!(ended, name == "tcp", "{name}: {last:?}");
                close(session.stream, name).await;
            }
        }
    }

    // The clients served on TCP in the two rounds closed without END; WebSocket has none.
    let served = if tcp_requires { 1 } else { 3 };
    let truncated = total(metrics, "latticeshield_truncated_sessions_total").await;
    assert_eq!(truncated, 2 * served, "{extra}");

    let mut child = bridge.0.take().unwrap();
    child.kill().unwrap();
    let log = String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap();
    let lines = |parts: &[&str]| {
        log.lines()
            .filter(|l| parts.iter().all(|p| l.contains(p)))
            .count()
    };
    let fp = keyfile::fingerprint(&keyfile::load_verifying_key(&client_vk).unwrap());
    let authenticated = format!(" suite=p384-mlkem1024 client_key=SHA-384:{fp} listener=");
    // Two rounds, and the session that was live during the rotation.
    for (name, _, _, requires) in data_listeners {
        let field = format!(" listener={name}");
        let count = |message: &str| lines(&[message, &field]);
        let label = format!("{name}: {extra}\n{log}");
        let expect = |on: usize, off: usize| if requires { on } else { off };
        let tcp = usize::from(name == "tcp");
        assert_eq!(count("los dos sentidos terminaron con END"), tcp, "{label}");
        let truncated = tcp * 2 * expect(1, 3);
        assert_eq!(count("sesion truncada"), truncated, "{label}");
        assert_eq!(
            lines(&[
                "handshake PQC completado — cliente autenticado, canal cifrado activo peer=",
                &format!("{authenticated}{name}"),
            ]),
            expect(3, 0),
            "{label}"
        );
        assert_eq!(
            lines(&[
                "handshake PQC completado — canal cifrado activo peer=",
                &format!(" suite=p384-mlkem1024 listener={name}"),
            ]),
            expect(0, 7),
            "{label}"
        );
        assert_eq!(
            count("handshake PQC fallido: peer reported ClientAuthRequired peer="),
            expect(2, 0),
            "{label}"
        );
        assert_eq!(
            count("handshake PQC fallido: handshake failed: client authentication failed peer="),
            expect(2, 0),
            "{label}"
        );
        // The hello checks, and on TCP the connection of `wait_listening`.
        assert_eq!(
            count("el peer cerro durante el handshake: "),
            2 + usize::from(name == "tcp"),
            "{label}"
        );
    }
    assert_eq!(
        lines(&["admin: handshake failed: peer reported ClientAuthRequired"]),
        2,
        "{log}"
    );
    assert_eq!(
        lines(&["admin: handshake failed: handshake failed: client authentication failed"]),
        2,
        "{log}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn websocket_auth_off_opens_only_the_websocket_listener() {
    assert_listener_rules("", "require_client_auth = false\n", true, false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn websocket_auth_on_with_global_off_requires_a_key_only_on_websocket() {
    let auth = "require_client_auth = false\n";
    assert_listener_rules(auth, "require_client_auth = true\n", false, true).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn websocket_auth_unset_follows_the_global_setting() {
    assert_listener_rules("", "", true, true).await;
    assert_listener_rules("require_client_auth = false\n", "", false, false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn websocket_auth_equal_to_the_global_setting_changes_nothing() {
    assert_listener_rules("", "require_client_auth = true\n", true, true).await;
    let off = "require_client_auth = false\n";
    assert_listener_rules(off, off, false, false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn explicit_global_auth_on_behaves_as_unset() {
    let on = "require_client_auth = true\n";
    assert_listener_rules(on, "", true, true).await;
    assert_listener_rules(on, "require_client_auth = false\n", true, false).await;
}

/// A client that never speaks is dropped with a line that names its listener.
#[tokio::test(flavor = "multi_thread")]
async fn handshake_timeout_log_names_the_listener() {
    let dir = tempfile::tempdir().unwrap();
    let ws_addr = free_addr();
    let (ws, roots) = websocket_section(dir.path(), ws_addr);
    let extra = format!("[auth]\nrequire_client_auth = false\n\n{ws}handshake_timeout_secs = 1\n");
    let (config, listen, _) = write_config(dir.path(), &extra);
    let toml = std::fs::read_to_string(&config).unwrap();
    std::fs::write(
        &config,
        toml.replace("[server]\n", "[server]\nhandshake_timeout_secs = 1\n"),
    )
    .unwrap();
    let mut bridge = spawn_bridge(&config);
    wait_listening(&mut bridge, listen, "timeout");
    wait_serving(ws_addr);
    for (addr, wss) in [(listen, None), (ws_addr, Some(&roots))] {
        let mut silent = connect(addr, wss).await;
        assert!(drain(&mut silent, "silent client").await.is_empty());
    }
    let mut child = bridge.0.take().unwrap();
    child.kill().unwrap();
    let log = String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap();
    for name in ["tcp", "ws"] {
        let field = format!(" listener={name}");
        let found = log
            .lines()
            .filter(|l| {
                l.contains("handshake timeout after 1s — closing connection peer=")
                    && l.ends_with(&field)
            })
            .count();
        assert_eq!(found, 1, "{name}: {log}");
    }
}

// ── T4.3h: key generation never destroys an existing key ─────────────────────

/// Every command that writes key files, with the two files it writes.
const KEYGEN_COMMANDS: &[(&str, [&str; 2])] = &[
    ("keygen", ["server.sk", "server.vk"]),
    ("admin-keygen", ["admin.sk", "admin.vk"]),
    #[cfg(feature = "tls-keygen")]
    ("tls-keygen", ["tls.crt", "tls.key"]),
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

/// Runs `cmd dir` and requires the refusal naming `existing`, with `dir` unchanged.
fn assert_refused(cmd: &str, dir: &Path, existing: &[&str]) {
    let before = snapshot(dir);
    let out = run(&[cmd, dir.to_str().unwrap()]);
    let names: Vec<_> = existing
        .iter()
        .map(|n| dir.join(n).display().to_string())
        .collect();
    assert_eq!(
        String::from_utf8(out.stderr).unwrap(),
        format!(
            "Error: no se sobrescribe {}; no se escribio nada (usa --force para sobrescribir)\n",
            names.join(", ")
        ),
        "{cmd}"
    );
    assert_eq!(out.status.code(), Some(1), "{cmd}");
    assert!(out.stdout.is_empty(), "{cmd}");
    assert!(snapshot(dir) == before, "{cmd}: files changed");
}

#[test]
fn keygen_commands_refuse_to_overwrite_an_existing_pair() {
    for (cmd, files) in KEYGEN_COMMANDS {
        let dir = tempfile::tempdir().unwrap();
        let out = run(&[cmd, dir.path().to_str().unwrap()]);
        assert_eq!(out.status.code(), Some(0), "{cmd}: {out:?}");
        assert_eq!(snapshot(dir.path()).len(), 2, "{cmd}");
        assert_refused(cmd, dir.path(), files);
    }
}

#[test]
fn keygen_commands_refuse_when_only_one_file_of_the_pair_exists() {
    for (cmd, files) in KEYGEN_COMMANDS {
        for lone in files {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join(lone), b"lone file").unwrap();
            assert_refused(cmd, dir.path(), &[lone]);
        }
    }
}

/// A dangling symlink or a directory at the path of either file is refused, with
/// the directory given as absolute, with a trailing slash or relative.
#[test]
fn keygen_commands_refuse_a_dangling_symlink_or_directory_at_either_path() {
    for (cmd, files) in KEYGEN_COMMANDS {
        for name in files {
            for symlink in [true, false] {
                let parent = tempfile::tempdir().unwrap();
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
                    let label = format!("{cmd} {arg} {name} symlink={symlink}");
                    let out = Command::new(BIN)
                        .args([cmd, arg])
                        .current_dir(parent.path())
                        .output()
                        .unwrap();
                    assert_eq!(out.status.code(), Some(1), "{label}: {out:?}");
                    assert!(out.stdout.is_empty(), "{label}: {out:?}");
                    assert_eq!(
                        String::from_utf8(out.stderr).unwrap(),
                        format!(
                            "Error: no se sobrescribe {}; no se escribio nada (usa --force para sobrescribir)\n",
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
fn keygen_commands_with_force_replace_the_pair() {
    for (cmd, files) in KEYGEN_COMMANDS {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_str().unwrap();
        assert_eq!(run(&[cmd, d]).status.code(), Some(0), "{cmd}");
        let before = snapshot(dir.path());
        let out = run(&[cmd, d, "--force"]);
        assert_eq!(out.status.code(), Some(0), "{cmd}: {out:?}");
        let after = snapshot(dir.path());
        assert_eq!(after.len(), 2, "{cmd}");
        for (old, new) in before.iter().zip(&after) {
            assert_eq!(old.0, new.0, "{cmd}");
            assert!(old.1 != new.1, "{cmd}: {} was not replaced", old.0);
        }
        let [a, b] = files.map(|f| dir.path().join(f));
        if *cmd == "tls-keygen" {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            latticeshield_bridge::tls::build_acceptor(&a, &b).unwrap();
        } else {
            assert_pair(
                dir.path(),
                files[0].strip_suffix(".sk").unwrap(),
                &out,
                "ML-DSA-87",
                2592,
            );
        }
    }
}

#[test]
fn keygen_commands_help_documents_force() {
    for cmd in ["keygen", "admin-keygen", "tls-keygen"] {
        let out = run(&[cmd, "--help"]);
        assert_eq!(out.status.code(), Some(0), "{cmd}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.contains("--force"), "{cmd}: {stdout}");
        assert!(
            stdout.contains("Overwrite existing files (the previous key is lost)"),
            "{cmd}: {stdout}"
        );
    }
}
