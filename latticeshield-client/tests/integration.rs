//! Integration tests for latticeshield-client.
//!
//! The "mock bridge" is `latticeshield_crypto::transport::server_handshake` plus
//! the v2 record channel (no latticeshield-bridge dependency). Each test listens
//! on 127.0.0.1 with an ephemeral port, runs under a time limit and aborts its
//! mock on drop.

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use latticeshield_crypto::handshake_v2::{ClientConfig, ServerConfig};
use latticeshield_crypto::keyfile;
use latticeshield_crypto::sig::{self, SigningKey, VerifyingKey};
use latticeshield_crypto::suite::{SignatureAlgorithm, SuiteId};
use latticeshield_crypto::transport::{self, Established};
use latticeshield_crypto::FrameResult;

use latticeshield_client::client_session::{self, HANDSHAKE_TIMEOUT};
use latticeshield_client::config::{PoolConfig, ReconnectConfig, ValidClientConfig};
use latticeshield_client::identity::{self, ClientIdentity};
use latticeshield_client::pool::ConnectionPool;

const LIMIT: Duration = Duration::from_secs(30);
const MAX_FRAME: usize = 65536;
const ML65: SignatureAlgorithm = SignatureAlgorithm::MlDsa65;
const ML87: SignatureAlgorithm = SignatureAlgorithm::MlDsa87;

// ── Helpers ──────────────────────────────────────────────────────────────────

async fn within<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, f)
        .await
        .expect("test exceeded its time limit")
}

/// Mock bridge: accepts connections forever, counts them, and runs `session`
/// on each one. Aborted on drop.
struct Mock {
    addr: SocketAddr,
    count: Arc<AtomicU32>,
    task: JoinHandle<()>,
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Mock {
    fn connections(&self) -> u32 {
        self.count.load(Ordering::SeqCst)
    }
}

async fn mock<F, Fut>(session: F) -> Mock
where
    F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicU32::new(0));
    let counter = count.clone();
    let task = tokio::spawn(async move {
        let mut sessions = tokio::task::JoinSet::new();
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            sessions.spawn(session(stream));
        }
    });
    Mock { addr, count, task }
}

/// Server side of the v2 handshake; `None` when it failed.
async fn serve(mut stream: TcpStream, cfg: &ServerConfig) -> Option<(Established, TcpStream)> {
    let est = transport::server_handshake(&mut stream, cfg, &mut OsRng, MAX_FRAME)
        .await
        .ok()?;
    Some((est, stream))
}

/// Echoes every DATA record up to the client's END and then finishes with its own.
async fn echo_records(est: &mut Established, stream: &mut TcpStream) {
    loop {
        match est.channel.read_frame(stream).await {
            Ok(FrameResult::Data(d)) => {
                if est.channel.write_frame(stream, &d).await.is_err() {
                    return;
                }
            }
            Ok(FrameResult::KeyRotate(_)) => {}
            Ok(FrameResult::End) => {
                let _ = est.channel.send_end(stream).await;
                return;
            }
            Err(_) => return,
        }
    }
}

/// A server key pair of `alg` on disk; returns the dir, the signing key and the
/// `server.vk` path.
fn server_keys(alg: SignatureAlgorithm) -> (tempfile::TempDir, SigningKey, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let (sk, vk) = sig::generate(alg, &mut OsRng);
    let vk_path = dir.path().join("server.vk");
    keyfile::save_verifying_key(&vk_path, &vk).unwrap();
    (dir, sk, vk_path)
}

fn server_config(
    suites: &[SuiteId],
    sk: SigningKey,
    clients: Option<Vec<VerifyingKey>>,
) -> Arc<ServerConfig> {
    Arc::new(ServerConfig::new(suites.to_vec(), sk, clients).unwrap())
}

fn client_config(
    bridge_addr: SocketAddr,
    suites: &[SuiteId],
    sk_path: Option<&Path>,
) -> ValidClientConfig {
    ValidClientConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        bridge_addr,
        server_vk_path: PathBuf::from("./keys/server.vk"),
        client_sk_path: sk_path.map(Path::to_path_buf),
        suites: suites.to_vec(),
        max_frame_size: MAX_FRAME,
        half_close_idle_timeout_secs: 600,
        log_level: "info".to_string(),
        pool: PoolConfig::default(),
        reconnect: ReconnectConfig::default(),
    }
}

fn retries(config: &mut ValidClientConfig, max_retries: u32) {
    config.reconnect = ReconnectConfig {
        max_retries,
        base_delay_ms: 10,
        max_delay_ms: 50,
    };
}

fn make_pool(bridge_addr: SocketAddr) -> Arc<ConnectionPool> {
    Arc::new(ConnectionPool::new(
        bridge_addr,
        PoolConfig {
            max_size: 1,
            idle_timeout_secs: 30,
            warm_size: 0,
            warm_interval_secs: 5,
        },
    ))
}

/// Starts `client_session::handle` for one user connection; returns the user's
/// side of it and the session task.
async fn start_client(
    config: ValidClientConfig,
    handshake: ClientConfig,
) -> (TcpStream, JoinHandle<anyhow::Result<()>>) {
    let user_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let user_addr = user_listener.local_addr().unwrap();
    let user_connect = tokio::spawn(async move { TcpStream::connect(user_addr).await.unwrap() });
    let (user_server_side, _) = user_listener.accept().await.unwrap();
    let user = user_connect.await.unwrap();
    let task = start_client_on(user_server_side, config, handshake);
    (user, task)
}

/// The same for a user connection that is already accepted.
fn start_client_on(
    user_server_side: TcpStream,
    config: ValidClientConfig,
    handshake: ClientConfig,
) -> JoinHandle<anyhow::Result<()>> {
    let limit = client_session::DRAIN_STALL_LIMIT;
    start_client_with_stall_limit(user_server_side, config, handshake, limit)
}

fn start_client_with_stall_limit(
    user_server_side: TcpStream,
    config: ValidClientConfig,
    handshake: ClientConfig,
    drain_stall_limit: Duration,
) -> JoinHandle<anyhow::Result<()>> {
    let peer: SocketAddr = "127.0.0.1:11111".parse().unwrap();
    let pool = make_pool(config.bridge_addr);
    tokio::spawn(client_session::handle_with_drain_stall_limit(
        user_server_side,
        peer,
        config,
        Arc::new(handshake),
        pool,
        None,
        drain_stall_limit,
    ))
}

/// The user connection ended without the bridge's END, before or after a tunnel was open:
/// handle returned Ok and the user side got a reset with no data.
async fn assert_reset_without_data(mut user: TcpStream, task: JoinHandle<anyhow::Result<()>>) {
    task.await
        .unwrap()
        .expect("handle returns Ok on a session error");
    let mut rest = Vec::new();
    let end = user.read_to_end(&mut rest).await.unwrap_err();
    assert_eq!(end.kind(), std::io::ErrorKind::ConnectionReset);
    assert!(rest.is_empty(), "no data may reach the user: {rest:?}");
}

async fn round_trip(user: &mut TcpStream, payload: &[u8]) {
    user.write_all(payload).await.unwrap();
    let mut response = vec![0u8; payload.len()];
    user.read_exact(&mut response).await.unwrap();
    assert_eq!(response, payload);
}

/// Spawns a trivial TCP echo backend (copies bytes back to sender).
async fn spawn_echo_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let (mut r, mut w) = tokio::io::split(stream);
            let _ = tokio::io::copy(&mut r, &mut w).await;
        }
    });
    addr
}

// ── Tests ─────────────────────────────────────────────────────────────────────

/// Full round-trip with the default suites and an ML-DSA-87 bridge key: the
/// mock bridge negotiates 0x0002, relays to an echo backend, and the data
/// comes back through the encrypted channel.
#[tokio::test]
async fn full_bridge_client_relay() {
    within(async {
        let (_dir, sk, vk_path) = server_keys(ML87);
        let server = server_config(&[SuiteId::P384MlKem1024], sk, None);
        let echo_addr = spawn_echo_backend().await;
        let (suite_tx, mut suite_rx) = tokio::sync::mpsc::channel(1);
        let bridge = mock(move |stream| {
            let (server, suite_tx) = (server.clone(), suite_tx.clone());
            async move {
                let Some((mut est, mut stream)) = serve(stream, &server).await else {
                    return;
                };
                suite_tx.send(est.suite.wire_id()).await.unwrap();
                let Ok(FrameResult::Data(plaintext)) = est.channel.read_frame(&mut stream).await
                else {
                    return;
                };
                let mut backend = TcpStream::connect(echo_addr).await.unwrap();
                backend.write_all(&plaintext).await.unwrap();
                backend.shutdown().await.unwrap();
                let mut echo = Vec::new();
                backend.read_to_end(&mut echo).await.unwrap();
                est.channel.write_frame(&mut stream, &echo).await.unwrap();
                est.channel.send_end(&mut stream).await.unwrap();
                let end = est.channel.read_frame(&mut stream).await;
                assert!(matches!(end, Ok(FrameResult::End)), "{end:?}");
            }
        })
        .await;

        let suites = [SuiteId::P384MlKem1024];
        let hs = identity::load_handshake_config(&suites, &vk_path, None).unwrap();
        let (mut user, task) = start_client(client_config(bridge.addr, &suites, None), hs).await;
        round_trip(&mut user, b"hello integration test").await;
        assert_eq!(suite_rx.recv().await, Some(0x0002));
        user.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
    })
    .await;
}

/// `suites = ["x25519-mlkem768"]` with an ML-DSA-65 bridge key negotiates 0x0001.
#[tokio::test]
async fn x25519_suite_with_ml_dsa_65_key_connects() {
    within(async {
        let (_dir, sk, vk_path) = server_keys(ML65);
        let server = server_config(&[SuiteId::X25519MlKem768], sk, None);
        let (suite_tx, mut suite_rx) = tokio::sync::mpsc::channel(1);
        let bridge = mock(move |stream| {
            let (server, suite_tx) = (server.clone(), suite_tx.clone());
            async move {
                if let Some((mut est, mut stream)) = serve(stream, &server).await {
                    suite_tx.send(est.suite.wire_id()).await.unwrap();
                    echo_records(&mut est, &mut stream).await;
                }
            }
        })
        .await;

        let suites = [SuiteId::X25519MlKem768];
        let hs = identity::load_handshake_config(&suites, &vk_path, None).unwrap();
        let (mut user, task) = start_client(client_config(bridge.addr, &suites, None), hs).await;
        round_trip(&mut user, b"suite one").await;
        assert_eq!(suite_rx.recv().await, Some(0x0001));
        user.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
    })
    .await;
}

/// Traffic flows both ways, including a bridge that speaks first after the
/// handshake (an upstream greeting).
#[tokio::test]
async fn traffic_flows_both_ways() {
    within(async {
        let (_dir, sk, vk_path) = server_keys(ML87);
        let server = server_config(&[SuiteId::P384MlKem1024], sk, None);
        let bridge = mock(move |stream| {
            let server = server.clone();
            async move {
                if let Some((mut est, mut stream)) = serve(stream, &server).await {
                    est.channel
                        .write_frame(&mut stream, b"greeting")
                        .await
                        .unwrap();
                    echo_records(&mut est, &mut stream).await;
                }
            }
        })
        .await;

        let suites = [SuiteId::P384MlKem1024];
        let hs = identity::load_handshake_config(&suites, &vk_path, None).unwrap();
        let (mut user, task) = start_client(client_config(bridge.addr, &suites, None), hs).await;
        let mut greeting = [0u8; 8];
        user.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"greeting");
        for i in 0..20u8 {
            round_trip(&mut user, &[i; 1000]).await;
        }
        user.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
    })
    .await;
}

/// The bridge rotates its direction mid-session: the client follows, answers
/// with its own rotation (reciprocity rule), and traffic keeps flowing both
/// ways. The client does not start rotations on its own.
#[tokio::test]
async fn key_rotate_survives_relay() {
    within(async {
        let (_dir, sk, vk_path) = server_keys(ML87);
        let server = server_config(&[SuiteId::P384MlKem1024], sk, None);
        let (seen_tx, mut seen_rx) = tokio::sync::mpsc::channel(4);
        let bridge = mock(move |stream| {
            let (server, seen_tx) = (server.clone(), seen_tx.clone());
            async move {
                let Some((mut est, mut stream)) = serve(stream, &server).await else {
                    return;
                };
                let mut salt = [0u8; 32];
                for _ in 0..3 {
                    // One DATA record from the client, then rotate and echo it.
                    let data = loop {
                        match est.channel.read_frame(&mut stream).await {
                            Ok(FrameResult::Data(d)) => break d,
                            Ok(FrameResult::KeyRotate(_)) => {
                                seen_tx.send("client rotated").await.unwrap();
                            }
                            Ok(FrameResult::End) => panic!("unexpected END"),
                            Err(_) => return,
                        }
                    };
                    OsRng.fill_bytes(&mut salt);
                    est.channel
                        .send_key_rotate(&mut stream, &salt)
                        .await
                        .unwrap();
                    est.channel.write_frame(&mut stream, &data).await.unwrap();
                }
                echo_records(&mut est, &mut stream).await;
            }
        })
        .await;

        let suites = [SuiteId::P384MlKem1024];
        let hs = identity::load_handshake_config(&suites, &vk_path, None).unwrap();
        let (mut user, task) = start_client(client_config(bridge.addr, &suites, None), hs).await;
        for i in 0..4u8 {
            round_trip(&mut user, format!("after rotation {i}").as_bytes()).await;
        }
        // Each of the first three rotations was answered before the next record.
        for _ in 0..2 {
            assert_eq!(seen_rx.recv().await, Some("client rotated"));
        }
        user.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
    })
    .await;
}

/// Client authentication: the bridge accepts the configured client key.
#[tokio::test]
async fn relay_with_v2_client_authentication() {
    within(async {
        let (dir, sk, vk_path) = server_keys(ML87);
        ClientIdentity::generate_and_save(dir.path(), ML87).unwrap();
        let sk_path = dir.path().join("client.sk");
        let client_vk = ClientIdentity::load(&sk_path).unwrap().verifying_key;
        let server = server_config(&[SuiteId::P384MlKem1024], sk, Some(vec![client_vk]));
        let (fp_tx, mut fp_rx) = tokio::sync::mpsc::channel(1);
        let bridge = mock(move |stream| {
            let (server, fp_tx) = (server.clone(), fp_tx.clone());
            async move {
                if let Some((mut est, mut stream)) = serve(stream, &server).await {
                    fp_tx.send(est.peer_fingerprint.clone()).await.unwrap();
                    echo_records(&mut est, &mut stream).await;
                }
            }
        })
        .await;

        let suites = [SuiteId::P384MlKem1024];
        let hs = identity::load_handshake_config(&suites, &vk_path, Some(&sk_path)).unwrap();
        let config = client_config(bridge.addr, &suites, Some(&sk_path));
        let (mut user, task) = start_client(config, hs).await;
        round_trip(&mut user, b"mutual-auth").await;
        let fp = fp_rx.recv().await.unwrap().expect("client fingerprint");
        assert_eq!(fp.len(), 96);
        user.shutdown().await.unwrap();
        task.await.unwrap().unwrap();
    })
    .await;
}

/// The bridge does not accept this client's key: the client reports an
/// authentication failure (the bridge's error frame) and does not retry.
#[tokio::test]
async fn rejected_client_key_is_not_retried() {
    within(async {
        let (dir, sk, vk_path) = server_keys(ML87);
        ClientIdentity::generate_and_save(dir.path(), ML87).unwrap();
        let (_, other_client) = sig::generate(ML87, &mut OsRng);
        let server = server_config(&[SuiteId::P384MlKem1024], sk, Some(vec![other_client]));
        let bridge = mock(move |stream| {
            let server = server.clone();
            async move {
                let _ = serve(stream, &server).await;
            }
        })
        .await;

        let suites = [SuiteId::P384MlKem1024];
        let sk_path = dir.path().join("client.sk");
        let hs = identity::load_handshake_config(&suites, &vk_path, Some(&sk_path)).unwrap();
        let mut config = client_config(bridge.addr, &suites, Some(&sk_path));
        retries(&mut config, 3);
        let (user, task) = start_client(config, hs).await;
        assert_reset_without_data(user, task).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            bridge.connections(),
            1,
            "authentication failures never retry"
        );
    })
    .await;
}

/// A wrong pinned key: the bridge's signature is rejected locally, an
/// authentication error that is not retried.
#[tokio::test]
async fn wrong_pinned_key_is_an_auth_error_not_retried() {
    within(async {
        let (_dir, _pinned_sk, vk_path) = server_keys(ML87);
        let (other_sk, _) = sig::generate(ML87, &mut OsRng);
        let server = server_config(&[SuiteId::P384MlKem1024], other_sk, None);
        let bridge = mock(move |stream| {
            let server = server.clone();
            async move {
                let _ = serve(stream, &server).await;
            }
        })
        .await;

        let suites = [SuiteId::P384MlKem1024];
        let hs = identity::load_handshake_config(&suites, &vk_path, None).unwrap();
        let mut config = client_config(bridge.addr, &suites, None);
        retries(&mut config, 3);
        let (user, task) = start_client(config, hs).await;
        assert_reset_without_data(user, task).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            bridge.connections(),
            1,
            "authentication failures never retry"
        );
    })
    .await;
}

/// A bridge that accepts none of the offered suites answers with the error
/// frame "no acceptable suite": a clear error, not retried.
#[tokio::test]
async fn no_acceptable_suite_is_not_retried() {
    within(async {
        let (_dir, _sk, vk_path) = server_keys(ML87);
        let (sk65, _) = sig::generate(ML65, &mut OsRng);
        let server = server_config(&[SuiteId::X25519MlKem768], sk65, None);
        let bridge = mock(move |stream| {
            let server = server.clone();
            async move {
                let _ = serve(stream, &server).await;
            }
        })
        .await;

        let suites = [SuiteId::P384MlKem1024];
        let hs = identity::load_handshake_config(&suites, &vk_path, None).unwrap();
        let mut config = client_config(bridge.addr, &suites, None);
        retries(&mut config, 3);
        let (user, task) = start_client(config, hs).await;
        assert_reset_without_data(user, task).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(bridge.connections(), 1, "negotiation failures never retry");
    })
    .await;
}

/// Garbage instead of a ServerHello is a transport error, retried as today.
#[tokio::test]
async fn garbage_server_hello_is_a_retried_transport_error() {
    within(async {
        let (_dir, _sk, vk_path) = server_keys(ML87);
        let bridge = mock(|mut stream| async move {
            let _ = transport::read_handshake_frame(&mut stream).await;
            let _ = stream.write_all(&[0xAB; 64]).await;
            let _ = stream.flush().await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        })
        .await;

        let suites = [SuiteId::P384MlKem1024];
        let hs = identity::load_handshake_config(&suites, &vk_path, None).unwrap();
        let mut config = client_config(bridge.addr, &suites, None);
        retries(&mut config, 2);
        let (user, task) = start_client(config, hs).await;
        assert_reset_without_data(user, task).await;
        assert_eq!(bridge.connections(), 3, "one attempt plus two retries");
    })
    .await;
}

/// A bridge that closes mid-handshake (half a ServerHello header) is a
/// transport error, retried as today.
#[tokio::test]
async fn close_mid_handshake_is_a_retried_transport_error() {
    within(async {
        let (_dir, _sk, vk_path) = server_keys(ML87);
        let bridge = mock(|mut stream| async move {
            let _ = transport::read_handshake_frame(&mut stream).await;
            let _ = stream.write_all(&[0x02, 0x00, 0x00]).await;
        })
        .await;

        let suites = [SuiteId::P384MlKem1024];
        let hs = identity::load_handshake_config(&suites, &vk_path, None).unwrap();
        let mut config = client_config(bridge.addr, &suites, None);
        retries(&mut config, 2);
        let (user, task) = start_client(config, hs).await;
        assert_reset_without_data(user, task).await;
        assert_eq!(bridge.connections(), 3, "one attempt plus two retries");
    })
    .await;
}

/// A bridge that stalls after M1 is cut off by the handshake timeout, a
/// transport error (no retries configured, so the session ends).
#[tokio::test]
async fn stalled_handshake_times_out() {
    within(async {
        let (_dir, _sk, vk_path) = server_keys(ML87);
        let bridge = mock(|mut stream| async move {
            let _ = transport::read_handshake_frame(&mut stream).await;
            tokio::time::sleep(Duration::from_secs(60)).await;
        })
        .await;

        let suites = [SuiteId::P384MlKem1024];
        let hs = identity::load_handshake_config(&suites, &vk_path, None).unwrap();
        let started = Instant::now();
        let (user, task) = start_client(client_config(bridge.addr, &suites, None), hs).await;
        assert_reset_without_data(user, task).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed >= HANDSHAKE_TIMEOUT && elapsed < HANDSHAKE_TIMEOUT + Duration::from_secs(5),
            "{elapsed:?}"
        );
        assert_eq!(bridge.connections(), 1);
    })
    .await;
}

/// Seals two records, then sends them per `order` (indices into the pair):
/// `[1]` drops the first, `[1, 0]` reorders them.
async fn tampered_records_close_the_session(order: &'static [usize]) {
    let (_dir, sk, vk_path) = server_keys(ML87);
    let server = server_config(&[SuiteId::P384MlKem1024], sk, None);
    let bridge = mock(move |stream| {
        let server = server.clone();
        async move {
            let Some((mut est, mut stream)) = serve(stream, &server).await else {
                return;
            };
            let mut records = [Vec::new(), Vec::new()];
            for (i, r) in records.iter_mut().enumerate() {
                est.channel
                    .write_frame(r, format!("record {i}").as_bytes())
                    .await
                    .unwrap();
            }
            for &i in order {
                stream.write_all(&records[i]).await.unwrap();
            }
            // Keep the connection open: only the client may end the session.
            let mut sink = Vec::new();
            let _ = stream.read_to_end(&mut sink).await;
        }
    })
    .await;

    let suites = [SuiteId::P384MlKem1024];
    let hs = identity::load_handshake_config(&suites, &vk_path, None).unwrap();
    let (user, task) = start_client(client_config(bridge.addr, &suites, None), hs).await;
    assert_reset_without_data(user, task).await;
    assert_eq!(bridge.connections(), 1);
}

#[tokio::test]
async fn dropped_record_closes_the_session() {
    within(tampered_records_close_the_session(&[1])).await;
}

#[tokio::test]
async fn reordered_records_close_the_session() {
    within(tampered_records_close_the_session(&[1, 0])).await;
}

// ── Bulk traffic, flow control and the first bytes after the handshake ──────

const BULK: usize = 5 * 1024 * 1024;

fn bulk_payload() -> Vec<u8> {
    let mut data = vec![0u8; BULK];
    OsRng.fill_bytes(&mut data);
    data
}

/// Echoes every DATA record like `echo_records`; with `rotate_every`, the mock
/// also rotates its direction before every `rotate_every`-th echo.
async fn echo_rotating(est: &mut Established, stream: &mut TcpStream, rotate_every: usize) {
    let mut salt = [0u8; 32];
    let mut n = 0usize;
    loop {
        match est.channel.read_frame(stream).await {
            Ok(FrameResult::Data(d)) => {
                n += 1;
                if rotate_every > 0 && n.is_multiple_of(rotate_every) {
                    OsRng.fill_bytes(&mut salt);
                    if est.channel.send_key_rotate(stream, &salt).await.is_err() {
                        return;
                    }
                }
                if est.channel.write_frame(stream, &d).await.is_err() {
                    return;
                }
            }
            Ok(FrameResult::KeyRotate(_)) => {}
            Ok(FrameResult::End) => {
                let _ = est.channel.send_end(stream).await;
                return;
            }
            Err(_) => return,
        }
    }
}

/// Echo that keeps reading while its own writes are blocked: records are
/// decrypted from buffered bytes and echoed by a separate writer task.
async fn echo_decoupled(est: Established, stream: TcpStream) {
    use latticeshield_crypto::channel::complete_frame_len;
    let channel = Arc::new(tokio::sync::Mutex::new(est.channel));
    let (mut r, mut w) = stream.into_split();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let writer_channel = channel.clone();
    let writer = tokio::spawn(async move {
        while let Some(d) = rx.recv().await {
            let mut sealed = Vec::new();
            writer_channel
                .lock()
                .await
                .write_frame(&mut sealed, &d)
                .await
                .unwrap();
            if w.write_all(&sealed).await.is_err() {
                return;
            }
        }
        // Everything was echoed: finish.
        let _ = writer_channel.lock().await.send_end(&mut w).await;
    });
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    'outer: loop {
        match r.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        while let Ok(Some(n)) = complete_frame_len(&buf, MAX_FRAME) {
            let res = channel.lock().await.read_frame(&mut &buf[..n]).await;
            buf.drain(..n);
            match res {
                Ok(FrameResult::Data(d)) => tx.send(d).unwrap(),
                Ok(FrameResult::KeyRotate(_)) => {}
                Ok(FrameResult::End) | Err(_) => break 'outer,
            }
        }
    }
    drop(tx);
    let _ = writer.await;
}

async fn bulk_echo(suite: SuiteId, alg: SignatureAlgorithm, decoupled: bool, rotate_every: usize) {
    let (_dir, sk, vk_path) = server_keys(alg);
    let server = server_config(&[suite], sk, None);
    let bridge = mock(move |stream| {
        let server = server.clone();
        async move {
            if let Some((mut est, mut stream)) = serve(stream, &server).await {
                if decoupled {
                    echo_decoupled(est, stream).await;
                } else {
                    echo_rotating(&mut est, &mut stream, rotate_every).await;
                }
            }
        }
    })
    .await;

    let hs = identity::load_handshake_config(&[suite], &vk_path, None).unwrap();
    let (user, task) = start_client(client_config(bridge.addr, &[suite], None), hs).await;
    let data = bulk_payload();
    let (mut ur, mut uw) = user.into_split();
    let echoed = if decoupled {
        // The user writes everything before it reads a single byte.
        uw.write_all(&data).await.unwrap();
        uw.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        ur.read_to_end(&mut echoed).await.unwrap();
        echoed
    } else {
        let sent = data.clone();
        let writer = tokio::spawn(async move {
            uw.write_all(&sent).await.unwrap();
            uw.shutdown().await.unwrap();
        });
        let mut echoed = Vec::new();
        ur.read_to_end(&mut echoed).await.unwrap();
        writer.await.unwrap();
        echoed
    };
    assert_eq!(echoed.len(), data.len());
    assert!(echoed == data, "echoed bytes differ");
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn bulk_two_way_echo_p384() {
    within(bulk_echo(SuiteId::P384MlKem1024, ML87, false, 0)).await;
}

#[tokio::test]
async fn bulk_two_way_echo_x25519() {
    within(bulk_echo(SuiteId::X25519MlKem768, ML65, false, 0)).await;
}

#[tokio::test]
async fn bulk_echo_user_reads_after_writing_p384() {
    within(bulk_echo(SuiteId::P384MlKem1024, ML87, true, 0)).await;
}

#[tokio::test]
async fn bulk_echo_user_reads_after_writing_x25519() {
    within(bulk_echo(SuiteId::X25519MlKem768, ML65, true, 0)).await;
}

#[tokio::test]
async fn bulk_echo_with_bridge_rotations_p384() {
    within(bulk_echo(SuiteId::P384MlKem1024, ML87, false, 50)).await;
}

#[tokio::test]
async fn bulk_echo_with_bridge_rotations_x25519() {
    within(bulk_echo(SuiteId::X25519MlKem768, ML65, false, 50)).await;
}

/// A user that stops reading does not stop the client from answering a
/// rotation the bridge starts after more data than the user socket holds.
#[tokio::test]
async fn rotation_is_answered_while_the_user_does_not_read() {
    within(async {
        let (_dir, sk, vk_path) = server_keys(ML87);
        let server = server_config(&[SuiteId::P384MlKem1024], sk, None);
        let (seen_tx, mut seen_rx) = tokio::sync::mpsc::channel(1);
        let bridge = mock(move |stream| {
            let (server, seen_tx) = (server.clone(), seen_tx.clone());
            async move {
                let Some((mut est, mut stream)) = serve(stream, &server).await else {
                    return;
                };
                for _ in 0..3 {
                    est.channel
                        .write_frame(&mut stream, &[7u8; 16 * 1024])
                        .await
                        .unwrap();
                }
                let mut salt = [0u8; 32];
                OsRng.fill_bytes(&mut salt);
                est.channel
                    .send_key_rotate(&mut stream, &salt)
                    .await
                    .unwrap();
                if let Ok(FrameResult::KeyRotate(_)) = est.channel.read_frame(&mut stream).await {
                    seen_tx.send(()).await.unwrap();
                }
                let mut sink = Vec::new();
                let _ = stream.read_to_end(&mut sink).await;
            }
        })
        .await;

        // Small user socket buffers: 48 KB cannot all sit in the kernel.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_send_buffer_size(4096).unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let user_listener = socket.listen(1).unwrap();
        let user_addr = user_listener.local_addr().unwrap();
        let user_socket = tokio::net::TcpSocket::new_v4().unwrap();
        user_socket.set_recv_buffer_size(4096).unwrap();
        let user_connect = tokio::spawn(user_socket.connect(user_addr));
        let (user_server_side, _) = user_listener.accept().await.unwrap();
        let mut user = user_connect.await.unwrap().unwrap();

        let suites = [SuiteId::P384MlKem1024];
        let hs = identity::load_handshake_config(&suites, &vk_path, None).unwrap();
        let config = client_config(bridge.addr, &suites, None);
        let pool = make_pool(config.bridge_addr);
        let peer: SocketAddr = "127.0.0.1:11111".parse().unwrap();
        let task = tokio::spawn(client_session::handle(
            user_server_side,
            peer,
            config,
            Arc::new(hs),
            pool,
            None,
        ));
        tokio::time::timeout(Duration::from_secs(5), seen_rx.recv())
            .await
            .expect("the client answered the rotation while the user was not reading")
            .unwrap();
        let mut got = vec![0u8; 3 * 16 * 1024];
        user.read_exact(&mut got).await.unwrap();
        assert!(got.iter().all(|&b| b == 7));
        user.shutdown().await.unwrap();
        drop(user);
        task.abort();
    })
    .await;
}

/// Log lines written while `f` runs on this thread.
async fn capture_logs<T>(f: impl Future<Output = T>) -> (T, String) {
    #[derive(Clone, Default)]
    struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let sink = Sink::default();
    let writer = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let out = f.await;
    drop(guard);
    let logs = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    (out, logs)
}

/// With client authentication, a bridge that completes the handshake and then
/// closes without a record (its backend is down) is a transport error: retried,
/// and no log line blames the client key.
#[tokio::test]
async fn close_before_first_record_is_a_retried_transport_error() {
    within(async {
        let (dir, sk, vk_path) = server_keys(ML87);
        ClientIdentity::generate_and_save(dir.path(), ML87).unwrap();
        let sk_path = dir.path().join("client.sk");
        let client_vk = ClientIdentity::load(&sk_path).unwrap().verifying_key;
        let server = server_config(&[SuiteId::P384MlKem1024], sk, Some(vec![client_vk]));
        let bridge = mock(move |stream| {
            let server = server.clone();
            async move {
                drop(serve(stream, &server).await);
            }
        })
        .await;

        let suites = [SuiteId::P384MlKem1024];
        let hs = identity::load_handshake_config(&suites, &vk_path, Some(&sk_path)).unwrap();
        let mut config = client_config(bridge.addr, &suites, Some(&sk_path));
        retries(&mut config, 2);
        let ((), logs) = capture_logs(async {
            let (user, task) = start_client(config, hs).await;
            assert_reset_without_data(user, task).await;
        })
        .await;
        assert_eq!(bridge.connections(), 3, "one attempt plus two retries");
        assert!(logs.contains("before its first record"), "{logs}");
        for line in logs.lines() {
            assert!(!line.to_lowercase().contains("key"), "{line}");
        }
    })
    .await;
}

/// Garbage after the handshake is a protocol error: the session ends, no retry.
#[tokio::test]
async fn garbage_after_handshake_is_a_protocol_error() {
    within(async {
        let (_dir, sk, vk_path) = server_keys(ML87);
        let server = server_config(&[SuiteId::P384MlKem1024], sk, None);
        let bridge = mock(move |stream| {
            let server = server.clone();
            async move {
                if let Some((_est, mut stream)) = serve(stream, &server).await {
                    let _ = stream.write_all(&[0xAB; 64]).await;
                    let mut sink = Vec::new();
                    let _ = stream.read_to_end(&mut sink).await;
                }
            }
        })
        .await;

        let suites = [SuiteId::P384MlKem1024];
        let hs = identity::load_handshake_config(&suites, &vk_path, None).unwrap();
        let mut config = client_config(bridge.addr, &suites, None);
        retries(&mut config, 3);
        let ((), logs) = capture_logs(async {
            let (user, task) = start_client(config, hs).await;
            assert_reset_without_data(user, task).await;
        })
        .await;
        assert_eq!(bridge.connections(), 1, "protocol errors never retry");
        assert!(logs.contains("protocol error"), "{logs}");
    })
    .await;
}

/// After the user's EOF the client sent its END; bridge rotations that follow are not
/// answered, and the whole response reaches the user.
#[tokio::test]
async fn rotations_after_half_close_keep_the_response() {
    within(async {
        let (_dir, sk, vk_path) = server_keys(ML87);
        let server = server_config(&[SuiteId::P384MlKem1024], sk, None);
        let bridge = mock(move |stream| {
            let server = server.clone();
            async move {
                let Some((mut est, mut stream)) = serve(stream, &server).await else {
                    return;
                };
                // Only after the client's END: send and rotate.
                while est.channel.read_frame(&mut stream).await.is_ok() {}
                let mut salt = [0u8; 32];
                for i in 0..5u8 {
                    est.channel
                        .write_frame(&mut stream, &[i; 16 * 1024])
                        .await
                        .unwrap();
                    OsRng.fill_bytes(&mut salt);
                    est.channel
                        .send_key_rotate(&mut stream, &salt)
                        .await
                        .unwrap();
                }
                est.channel.write_frame(&mut stream, b"end").await.unwrap();
                est.channel.send_end(&mut stream).await.unwrap();
            }
        })
        .await;

        let suites = [SuiteId::P384MlKem1024];
        let hs = identity::load_handshake_config(&suites, &vk_path, None).unwrap();
        let (mut user, task) = start_client(client_config(bridge.addr, &suites, None), hs).await;
        user.write_all(b"request").await.unwrap();
        user.shutdown().await.unwrap();
        let mut got = Vec::new();
        user.read_to_end(&mut got).await.unwrap();
        let mut want: Vec<u8> = (0..5u8).flat_map(|i| [i; 16 * 1024]).collect();
        want.extend_from_slice(b"end");
        assert_eq!(got.len(), want.len());
        assert!(got == want, "response differs");
        task.await.unwrap().unwrap();
    })
    .await;
}

/// Records decoded before a protocol error still reach the user.
#[tokio::test]
async fn decoded_data_is_flushed_before_a_protocol_error() {
    within(async {
        let (_dir, sk, vk_path) = server_keys(ML87);
        let server = server_config(&[SuiteId::P384MlKem1024], sk, None);
        let bridge = mock(move |stream| {
            let server = server.clone();
            async move {
                let Some((mut est, mut stream)) = serve(stream, &server).await else {
                    return;
                };
                let mut bytes = Vec::new();
                est.channel
                    .write_frame(&mut bytes, b"partial")
                    .await
                    .unwrap();
                bytes.extend_from_slice(&[0xAB; 64]);
                stream.write_all(&bytes).await.unwrap();
                let mut sink = Vec::new();
                let _ = stream.read_to_end(&mut sink).await;
            }
        })
        .await;

        let suites = [SuiteId::P384MlKem1024];
        let hs = identity::load_handshake_config(&suites, &vk_path, None).unwrap();
        let (mut user, task) = start_client(client_config(bridge.addr, &suites, None), hs).await;
        let mut got = Vec::new();
        let end = user.read_to_end(&mut got).await.unwrap_err();
        assert_eq!(end.kind(), std::io::ErrorKind::ConnectionReset);
        assert_eq!(got, b"partial");
        task.await.unwrap().unwrap();
    })
    .await;
}

#[path = "integration/half_close.rs"]
mod half_close;
