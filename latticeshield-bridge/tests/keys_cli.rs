//! Binary-level tests of the v2 key files (T4.3b) and the v2 wire (T4.3c):
//! `keygen` / `admin-keygen` with `--algorithm` (default ML-DSA-87), a bridge
//! refusing a key that cannot serve `[crypto].allowed_suites`, and a default
//! bridge serving suite 0x0002.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use latticeshield_crypto::keyfile;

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

fn free_addr() -> std::net::SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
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
/// fail to bind; none may appear for a refused configuration.
fn assert_nothing_started(out: &Output) {
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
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

/// The real binary with the control plane enabled registers and sends a signed
/// heartbeat over plain `http://127.0.0.1` (the config only requires a valid URL).
#[tokio::test(flavor = "multi_thread")]
async fn run_with_control_plane_registers_and_sends_signed_heartbeat() {
    use latticeshield_crypto::sig;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let cloud = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/agents/register"))
        .respond_with(
            ResponseTemplate::new(201).set_body_json(serde_json::json!({ "agent_id": "a1" })),
        )
        .mount(&cloud)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/agents/a1/heartbeat"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .mount(&cloud)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let cloud_keys = tempfile::tempdir().unwrap();
    let out = run(&["admin-keygen", cloud_keys.path().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    let extra = format!(
        "[auth]\nrequire_client_auth = false\n\n[control_plane]\nenabled = true\n\
         endpoint = \"{}\"\nheartbeat_interval_secs = 5\ncloud_vk_path = \"{}\"\n",
        cloud.uri(),
        cloud_keys.path().join("admin.vk").display()
    );
    let (config, _, _) = write_config(dir.path(), &extra);
    let mut bridge = spawn_bridge(&config);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let reqs = loop {
        let reqs = cloud.received_requests().await.unwrap();
        if reqs.iter().any(|r| r.url.path().ends_with("/heartbeat")) {
            break reqs;
        }
        let child = bridge.0.as_mut().unwrap();
        if child.try_wait().unwrap().is_some() {
            let out = bridge.0.take().unwrap().wait_with_output().unwrap();
            panic!("bridge exited: {out:?}");
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no heartbeat within 30 s"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    let child = bridge.0.as_mut().unwrap();
    assert!(child.try_wait().unwrap().is_none(), "bridge must still run");
    child.kill().unwrap();
    let out = bridge.0.take().unwrap().wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert!(!stdout.contains("panicked"), "{stdout}");

    let vk = keyfile::load_verifying_key(&dir.path().join("server.vk")).unwrap();
    let reg = reqs
        .iter()
        .find(|r| r.url.path() == "/api/v1/agents/register")
        .expect("registration");
    let body: serde_json::Value = serde_json::from_slice(&reg.body).unwrap();
    let hex = body["server_vk"].as_str().unwrap();
    let raw: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    assert_eq!(keyfile::decode_verifying_key(&raw).unwrap(), vk);
    assert_eq!(body["algorithm"], "ML-DSA-87");
    assert_eq!(body["fingerprint"], keyfile::fingerprint(&vk));

    let hb = reqs
        .iter()
        .find(|r| r.url.path() == "/api/v1/agents/a1/heartbeat")
        .unwrap();
    let text = std::str::from_utf8(&hb.body).unwrap();
    // The signed bytes are the body without its trailing `signature` field.
    let at = text.rfind(",\"signature\":\"").expect("signature last");
    let signed = format!("{}}}", &text[..at]);
    let body: serde_json::Value = serde_json::from_str(text).unwrap();
    use base64::Engine as _;
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(body["signature"].as_str().unwrap())
        .unwrap();
    let signature = sig::Signature::from_bytes(vk.algorithm(), &sig_bytes).unwrap();
    sig::verify(
        &vk,
        signed.as_bytes(),
        sig::BRIDGE_HEARTBEAT_CONTEXT,
        &signature,
    )
    .expect("heartbeat signature verifies");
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
    let token_in_toml = format!("{control_plane}install_token = \"t0ken\"\n");
    // (extra TOML, environment, expected warnings)
    type Case<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a [&'a str]);
    let cases: [Case; 7] = [
        ("", &[], &[]),
        // The environment takes over a token left in the file: no warning.
        (&token_in_toml, &[("INSTALL_TOKEN", "env-t0ken")], &[]),
        (
            &token_in_toml,
            &[],
            &["install_token is set in TOML config — in production, use the $INSTALL_TOKEN env var instead to avoid credentials in config files"],
        ),
        (
            &control_plane,
            &[],
            &["control_plane.install_token is not set — the cloud cannot authenticate this bridge on registration"],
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
