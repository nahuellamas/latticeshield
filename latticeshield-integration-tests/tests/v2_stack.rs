//! Full stack end to end on protocol v2: suites, client authentication and
//! negotiation failures (S2, S8). Each test runs on the current-thread runtime
//! so `LogCapture` sees what the bridge and the client report.

#[path = "common/mod.rs"]
mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::log_capture::LogCapture;
use common::pqc_stack::{
    spawn_stack_with_options, ClientAuth, StackHandles, StackOptions, TempKeyDir,
};
use latticeshield_client::config::ReconnectConfig;
use latticeshield_crypto::keyfile;
use latticeshield_crypto::suite::{SignatureAlgorithm, SuiteId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// Upper bound for every test in this file.
const TEST_LIMIT: Duration = Duration::from_secs(30);

/// Retries enabled, so a retried failure would show as a second bridge connection.
fn retrying() -> ReconnectConfig {
    ReconnectConfig {
        max_retries: 3,
        base_delay_ms: 50,
        max_delay_ms: 200,
    }
}

/// Echo backend that counts the connections it accepts.
async fn counting_echo_backend() -> (SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    let task = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            c.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    (addr, count, task)
}

async fn echo_round_trip(stack: &StackHandles, msg: &[u8]) {
    let mut conn = TcpStream::connect(stack.client_addr).await.unwrap();
    conn.write_all(msg).await.unwrap();
    let mut buf = vec![0u8; msg.len()];
    tokio::time::timeout(Duration::from_secs(5), conn.read_exact(&mut buf))
        .await
        .expect("echo should not time out")
        .expect("echo should succeed");
    assert_eq!(buf, msg);
}

fn suite_label(suite: SuiteId) -> String {
    format!("suite={suite}")
}

/// Round trip through the stack, then checks that both sides logged the
/// expected suite and that the bridge and backend saw exactly one connection.
async fn assert_relays_with_suite(opts: StackOptions, expected: SuiteId) {
    let (logs, _guard) = LogCapture::install();
    let key_dir = TempKeyDir::new().unwrap();
    let (backend, backend_conns, backend_task) = counting_echo_backend().await;
    let (mut stack, mut events) = spawn_stack_with_options(backend, &opts, key_dir.path())
        .await
        .unwrap();

    let vk = keyfile::load_verifying_key(&key_dir.path().join("server.vk")).unwrap();
    assert_eq!(vk.algorithm(), opts.bridge_key);
    assert_eq!(expected.params().signature, opts.bridge_key);

    echo_round_trip(&stack, b"over-v2").await;

    assert_eq!(stack.bridge_accepted.load(Ordering::SeqCst), 1);
    assert_eq!(backend_conns.load(Ordering::SeqCst), 1);
    assert!(stack.bridge_errors.try_recv().is_err(), "no bridge error");
    assert!(events.try_recv().is_err(), "no reconnect event");

    let client_line = format!(
        "handshake complete: suite {expected} (0x{:04x})",
        expected.wire_id()
    );
    assert_eq!(
        logs.matching(&[&client_line]).len(),
        1,
        "client log: {:?}",
        logs.events()
    );
    assert_eq!(
        logs.matching(&["handshake PQC completado", &suite_label(expected)])
            .len(),
        1,
        "bridge log: {:?}",
        logs.events()
    );

    stack.shutdown();
    backend_task.abort();
}

#[tokio::test]
async fn v2_stack_default_suite() {
    tokio::time::timeout(TEST_LIMIT, async {
        assert_relays_with_suite(StackOptions::default(), SuiteId::P384MlKem1024).await;
    })
    .await
    .expect("test time limit");
}

#[tokio::test]
async fn v2_stack_x25519_mlkem768_with_ml_dsa_65() {
    tokio::time::timeout(TEST_LIMIT, async {
        let opts = StackOptions {
            bridge_suites: vec![SuiteId::X25519MlKem768],
            bridge_key: SignatureAlgorithm::MlDsa65,
            client_suites: vec![SuiteId::X25519MlKem768],
            ..StackOptions::default()
        };
        assert_relays_with_suite(opts, SuiteId::X25519MlKem768).await;
    })
    .await
    .expect("test time limit");
}

#[tokio::test]
async fn v2_stack_client_auth_accepted() {
    tokio::time::timeout(TEST_LIMIT, async {
        let (logs, _guard) = LogCapture::install();
        let key_dir = TempKeyDir::new().unwrap();
        let (backend, backend_conns, backend_task) = counting_echo_backend().await;
        let opts = StackOptions {
            client_auth: ClientAuth::Accepted,
            ..StackOptions::default()
        };
        let (mut stack, mut events) = spawn_stack_with_options(backend, &opts, key_dir.path())
            .await
            .unwrap();

        echo_round_trip(&stack, b"authenticated").await;

        assert_eq!(stack.bridge_accepted.load(Ordering::SeqCst), 1);
        assert_eq!(backend_conns.load(Ordering::SeqCst), 1);
        assert!(stack.bridge_errors.try_recv().is_err(), "no bridge error");
        assert!(events.try_recv().is_err(), "no reconnect event");

        let client_vk =
            keyfile::load_verifying_key(&key_dir.path().join("client/client.vk")).unwrap();
        let fp = format!("client_key=SHA-384:{}", keyfile::fingerprint(&client_vk));
        assert_eq!(
            logs.matching(&["cliente autenticado", &fp, "suite=p384-mlkem1024"])
                .len(),
            1,
            "bridge must log the authenticated client key: {:?}",
            logs.events()
        );

        stack.shutdown();
        backend_task.abort();
    })
    .await
    .expect("test time limit");
}

/// Connects a user, sends bytes and expects the client to close the user side
/// without relaying anything. Returns how long the close took.
async fn expect_closed_without_relay(stack: &StackHandles) -> Duration {
    let started = Instant::now();
    let mut conn = TcpStream::connect(stack.client_addr).await.unwrap();
    let _ = conn.write_all(b"must-not-arrive").await;
    let mut buf = [0u8; 64];
    match tokio::time::timeout(Duration::from_secs(5), conn.read(&mut buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(n)) => panic!("{n} bytes relayed to the user, expected none"),
        Err(_) => panic!("user side not closed within 5s"),
    }
    started.elapsed()
}

/// Waits past the retry back-off, then checks that nothing was retried or relayed.
async fn assert_single_attempt_nothing_relayed(
    stack: &mut StackHandles,
    events: &mut tokio::sync::mpsc::Receiver<latticeshield_client::ReconnectEvent>,
    backend_conns: &AtomicUsize,
) -> String {
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        stack.bridge_accepted.load(Ordering::SeqCst),
        1,
        "the client must not retry"
    );
    assert_eq!(
        backend_conns.load(Ordering::SeqCst),
        0,
        "nothing may reach the backend"
    );
    assert!(events.try_recv().is_err(), "no reconnect event");
    let err = stack
        .bridge_errors
        .try_recv()
        .expect("the bridge session must fail");
    assert!(
        stack.bridge_errors.try_recv().is_err(),
        "exactly one bridge error"
    );
    err
}

#[tokio::test]
async fn v2_stack_client_key_not_accepted() {
    tokio::time::timeout(TEST_LIMIT, async {
        let (logs, _guard) = LogCapture::install();
        let key_dir = TempKeyDir::new().unwrap();
        let (backend, backend_conns, backend_task) = counting_echo_backend().await;
        let opts = StackOptions {
            client_auth: ClientAuth::NotAccepted,
            reconnect: retrying(),
            ..StackOptions::default()
        };
        let (mut stack, mut events) = spawn_stack_with_options(backend, &opts, key_dir.path())
            .await
            .unwrap();

        expect_closed_without_relay(&stack).await;
        let err =
            assert_single_attempt_nothing_relayed(&mut stack, &mut events, &backend_conns).await;
        assert!(
            err.contains("client authentication failed"),
            "bridge error: {err}"
        );
        assert_eq!(
            logs.matching(&["WARN", "session rejected — no retry: auth:"])
                .len(),
            1,
            "client must report an authentication failure: {:?}",
            logs.events()
        );
        assert!(logs.matching(&["handshake PQC completado"]).is_empty());

        stack.shutdown();
        backend_task.abort();
    })
    .await
    .expect("test time limit");
}

#[tokio::test]
async fn v2_stack_suite_mismatch() {
    tokio::time::timeout(TEST_LIMIT, async {
        let (logs, _guard) = LogCapture::install();
        let key_dir = TempKeyDir::new().unwrap();
        let (backend, backend_conns, backend_task) = counting_echo_backend().await;
        // Bridge: p384-mlkem1024 with ML-DSA-87; client: x25519-mlkem768 pinning
        // an ML-DSA-65 bridge key.
        let opts = StackOptions {
            client_suites: vec![SuiteId::X25519MlKem768],
            client_pins_other_key: Some(SignatureAlgorithm::MlDsa65),
            reconnect: retrying(),
            ..StackOptions::default()
        };
        let (mut stack, mut events) = spawn_stack_with_options(backend, &opts, key_dir.path())
            .await
            .unwrap();

        let took = expect_closed_without_relay(&stack).await;
        assert!(
            took < Duration::from_secs(2),
            "negotiation failure must be immediate, not a timeout ({took:?})"
        );
        let err =
            assert_single_attempt_nothing_relayed(&mut stack, &mut events, &backend_conns).await;
        assert!(err.contains("no acceptable suite"), "bridge error: {err}");
        assert!(!err.contains("timeout"), "bridge error: {err}");
        assert_eq!(
            logs.matching(&[
                "WARN",
                "handshake rejected — no retry: negotiation:",
                "NoAcceptableSuite"
            ])
            .len(),
            1,
            "client must report the negotiation error: {:?}",
            logs.events()
        );
        assert_eq!(
            logs.matching(&[
                "bridge reported NoAcceptableSuite: no acceptable suite: none of the offered suites is accepted; compare [client].suites on the client with [crypto].allowed_suites on the bridge"
            ])
            .len(),
            1,
            "the error must name both settings: {:?}",
            logs.events()
        );
        assert!(logs.matching(&["timed out"]).is_empty());

        stack.shutdown();
        backend_task.abort();
    })
    .await
    .expect("test time limit");
}

// ── Large transfers, rotation, backend down, bridge restart (T4.3c) ────────────

/// Size of the large echo transfers.
const BIG: usize = 5 * 1024 * 1024;

/// Payload whose bytes depend on their position, so loss or reordering shows.
fn big_payload() -> Vec<u8> {
    (0..BIG).map(|i| (i ^ (i >> 8) ^ (i >> 16)) as u8).collect()
}

/// Echo of `data` through the stack with the user writing and reading at the
/// same time. `chunk_pause` paces the writes (64 KiB chunks).
async fn echo_concurrent(stack: &StackHandles, data: Arc<Vec<u8>>, chunk_pause: Option<Duration>) {
    let conn = TcpStream::connect(stack.client_addr).await.unwrap();
    let (mut r, mut w) = conn.into_split();
    let to_send = Arc::clone(&data);
    let writer = tokio::spawn(async move {
        for chunk in to_send.chunks(64 * 1024) {
            w.write_all(chunk).await.unwrap();
            if let Some(pause) = chunk_pause {
                tokio::time::sleep(pause).await;
            }
        }
        w
    });
    let mut received = vec![0u8; data.len()];
    r.read_exact(&mut received).await.expect("echo read");
    let _w = writer.await.expect("writer task");
    assert!(received == *data, "received bytes differ from sent bytes");
}

/// Spawns a stack with `opts` and runs a 5 MB concurrent echo through it.
async fn big_echo_concurrent(opts: StackOptions) {
    let key_dir = TempKeyDir::new().unwrap();
    let (backend, backend_conns, backend_task) = counting_echo_backend().await;
    let (mut stack, _events) = spawn_stack_with_options(backend, &opts, key_dir.path())
        .await
        .unwrap();
    echo_concurrent(&stack, Arc::new(big_payload()), None).await;
    assert_eq!(stack.bridge_accepted.load(Ordering::SeqCst), 1);
    assert_eq!(backend_conns.load(Ordering::SeqCst), 1);
    assert!(stack.bridge_errors.try_recv().is_err(), "no bridge error");
    stack.shutdown();
    backend_task.abort();
}

#[tokio::test]
async fn v2_stack_big_echo_concurrent_default_suite() {
    tokio::time::timeout(TEST_LIMIT, big_echo_concurrent(StackOptions::default()))
        .await
        .expect("test time limit");
}

#[tokio::test]
async fn v2_stack_big_echo_concurrent_x25519_mlkem768() {
    let opts = StackOptions {
        bridge_suites: vec![SuiteId::X25519MlKem768],
        bridge_key: SignatureAlgorithm::MlDsa65,
        client_suites: vec![SuiteId::X25519MlKem768],
        ..StackOptions::default()
    };
    tokio::time::timeout(TEST_LIMIT, big_echo_concurrent(opts))
        .await
        .expect("test time limit");
}

/// Size a user can write through the echo stack before it reads anything.
///
/// The backend echoes while it receives, so everything the user has not read
/// yet sits in the socket buffers along the path. Once they are full the relays
/// stop reading (backpressure) and the user's write waits until the user reads:
/// writing more than the path holds stalls by design, and how much it holds
/// depends on the kernel and on the load (5 MB sometimes did not fit).
/// 256 KiB always fits: the path has six socket hops (user, client, bridge,
/// backend and back), and with the default buffers each one takes at least
/// 64 KiB, 384 KiB in total, without counting send buffers, buffer growth or
/// the relays' own buffers. It is still several records of the maximum size.
/// Larger echoes must read while they write: see `echo_concurrent`.
const WRITE_FIRST: usize = 256 * 1024;

/// A user that writes its whole message before it reads any of the echo is not
/// blocked by the relays and gets every byte back.
#[tokio::test]
async fn v2_stack_echo_write_all_then_read() {
    tokio::time::timeout(TEST_LIMIT, async {
        let key_dir = TempKeyDir::new().unwrap();
        let (backend, _conns, backend_task) = counting_echo_backend().await;
        let (mut stack, _events) =
            spawn_stack_with_options(backend, &StackOptions::default(), key_dir.path())
                .await
                .unwrap();
        let mut data = big_payload();
        data.truncate(WRITE_FIRST);
        let mut conn = TcpStream::connect(stack.client_addr).await.unwrap();
        conn.write_all(&data).await.expect("write everything first");
        let mut received = vec![0u8; data.len()];
        conn.read_exact(&mut received)
            .await
            .expect("then read it back");
        assert!(received == data, "received bytes differ from sent bytes");
        assert!(stack.bridge_errors.try_recv().is_err(), "no bridge error");
        stack.shutdown();
        backend_task.abort();
    })
    .await
    .expect("test time limit");
}

#[tokio::test]
async fn v2_stack_big_echo_with_key_rotation() {
    tokio::time::timeout(TEST_LIMIT, async {
        let (logs, _guard) = LogCapture::install();
        let key_dir = TempKeyDir::new().unwrap();
        let (backend, _conns, backend_task) = counting_echo_backend().await;
        let opts = StackOptions {
            key_rotation_interval: Some(Duration::from_millis(20)),
            ..StackOptions::default()
        };
        let (mut stack, _events) = spawn_stack_with_options(backend, &opts, key_dir.path())
            .await
            .unwrap();
        // 80 chunks 5 ms apart: the transfer spans many 20 ms rotation intervals.
        echo_concurrent(
            &stack,
            Arc::new(big_payload()),
            Some(Duration::from_millis(5)),
        )
        .await;
        let rotations = stack
            .bridge_metrics
            .key_rotations_total
            .load(Ordering::Relaxed);
        assert!(
            rotations >= 2,
            "expected at least two rotations, got {rotations}"
        );
        assert_eq!(
            logs.matching(&["clave de sesion rotada"]).len() as u64,
            rotations,
            "bridge log: {:?}",
            logs.events()
        );
        assert!(stack.bridge_errors.try_recv().is_err(), "no bridge error");
        stack.shutdown();
        backend_task.abort();
    })
    .await
    .expect("test time limit");
}

#[tokio::test]
async fn v2_stack_client_auth_backend_down_is_a_transport_failure() {
    tokio::time::timeout(TEST_LIMIT, async {
        let (logs, _guard) = LogCapture::install();
        let key_dir = TempKeyDir::new().unwrap();
        // An address with nothing listening on it.
        let backend = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap()
        };
        let reconnect = retrying();
        let opts = StackOptions {
            client_auth: ClientAuth::Accepted,
            reconnect: reconnect.clone(),
            ..StackOptions::default()
        };
        let (mut stack, mut events) = spawn_stack_with_options(backend, &opts, key_dir.path())
            .await
            .unwrap();

        expect_closed_without_relay(&stack).await;
        let attempts = 1 + reconnect.max_retries as usize;
        assert_eq!(
            stack.bridge_accepted.load(Ordering::SeqCst),
            attempts,
            "the client retries a transport failure up to max_retries"
        );
        let mut exhausted = None;
        while let Ok(ev) = events.try_recv() {
            if let latticeshield_client::ReconnectEvent::Exhausted { attempts, .. } = ev {
                exhausted = Some(attempts);
            }
        }
        assert_eq!(exhausted, Some(reconnect.max_retries));
        for _ in 0..attempts {
            let err = stack
                .bridge_errors
                .try_recv()
                .expect("one bridge error per attempt");
            assert!(err.contains("conexion a backend"), "bridge error: {err}");
        }
        assert!(
            stack.bridge_errors.try_recv().is_err(),
            "no other bridge error"
        );
        assert!(
            logs.matching(&["rejected"]).is_empty(),
            "the client key must not be reported as rejected: {:?}",
            logs.events()
        );

        stack.shutdown();
    })
    .await
    .expect("test time limit");
}

#[tokio::test]
async fn v2_stack_bridge_stopped_mid_transfer_then_restarted() {
    tokio::time::timeout(TEST_LIMIT, async {
        let key_dir = TempKeyDir::new().unwrap();
        let (backend, _conns, backend_task) = counting_echo_backend().await;
        let opts = StackOptions {
            reconnect: retrying(),
            ..StackOptions::default()
        };
        let (mut stack, _events) = spawn_stack_with_options(backend, &opts, key_dir.path())
            .await
            .unwrap();

        let data = Arc::new(big_payload());
        let conn = TcpStream::connect(stack.client_addr).await.unwrap();
        let (mut r, mut w) = conn.into_split();
        let to_send = Arc::clone(&data);
        let writer = tokio::spawn(async move {
            for chunk in to_send.chunks(64 * 1024) {
                if w.write_all(chunk).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            w
        });

        // Stop the bridge once part of the echo came back.
        let mut buf = vec![0u8; 64 * 1024];
        let mut received = 0usize;
        while received < 1024 * 1024 {
            let n = r.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed before the bridge was stopped");
            received += n;
        }
        stack.stop_bridge().await;

        // The user connection ends (retries hit a stopped bridge) before 5 MB.
        loop {
            match r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => received += n,
            }
        }
        assert!(
            received < BIG,
            "transfer must not complete with the bridge stopped"
        );
        let _ = writer.await;

        // Bridge back on the same address: a new user connection works.
        let before = stack.bridge_accepted.load(Ordering::SeqCst);
        stack.restart_bridge().await.unwrap();
        echo_round_trip(&stack, b"after-restart").await;
        assert_eq!(stack.bridge_accepted.load(Ordering::SeqCst), before + 1);

        stack.shutdown();
        backend_task.abort();
    })
    .await
    .expect("test time limit");
}
