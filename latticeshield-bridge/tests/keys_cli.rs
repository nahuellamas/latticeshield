//! Binary-level tests of the v2 key files (T4.3b): `keygen` / `admin-keygen`
//! with `--algorithm`, and a bridge refusing an ML-DSA-87 server key while the
//! wire is still protocol v1.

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
            (&[], "ML-DSA-65", 1952),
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

#[test]
fn bridge_with_ml_dsa_87_server_key_fails_and_does_not_listen() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().to_str().unwrap();
    let out = run(&["keygen", d, "--algorithm", "ml-dsa-87"]);
    assert_eq!(out.status.code(), Some(0));
    let free = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let (listen, metrics) = (free(), free());
    let config = dir.path().join("config.toml");
    std::fs::write(
        &config,
        format!(
            "[auth]\nrequire_client_auth = false\n\n[server]\nlisten_addr = \"{listen}\"\n\
             backend_addr = \"127.0.0.1:9\"\n\n[crypto]\nsigning_key_path = \"{}\"\n\n\
             [metrics]\nlisten_addr = \"{metrics}\"\n",
            dir.path().join("server.sk").display()
        ),
    )
    .unwrap();
    let _held = hold(&[listen, metrics]);
    let out = run_expect_exit(&config, "ML-DSA-87 server key");
    assert_ne!(out.status.code(), Some(0), "{out:?}");
    assert_nothing_started(&out);
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("this build still speaks protocol v1, which needs an ML-DSA-65 key"),
        "{stderr}"
    );
    assert!(stderr.contains("--algorithm ml-dsa-65"), "{stderr}");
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
    Killer(Some(
        Command::new(BIN)
            .args(["run", "--config", config.to_str().unwrap()])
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

/// Writes a bridge config with a fresh ML-DSA-65 server key and `extra` TOML.
fn write_config(
    dir: &Path,
    extra: &str,
) -> (
    std::path::PathBuf,
    std::net::SocketAddr,
    std::net::SocketAddr,
) {
    let out = run(&["keygen", dir.to_str().unwrap()]);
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
    let out = run(&[
        "admin-keygen",
        keys.path().to_str().unwrap(),
        "--algorithm",
        "ml-dsa-87",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let ml87 = keys.path().join("admin.vk");
    let bad = [
        (&raw, "missing header"),
        (&missing, "No such file"),
        (&ml87, "this build still speaks protocol v1"),
    ];
    for (kind, intro) in [
        ("auth", "no se pudo cargar la VK del cliente desde"),
        ("admin", "no se pudo cargar la VK del control plane desde"),
        ("cloud", "no se pudo cargar la VK del cloud desde"),
    ] {
        for (path, reason) in bad {
            // The cloud key is only ever verified, never used in the v1 handshake.
            if kind == "cloud" && path == &ml87 {
                continue;
            }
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
    assert_eq!(body["algorithm"], "ML-DSA-65");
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
