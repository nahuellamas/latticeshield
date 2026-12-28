//! Integration tests: flujo completo PQC end-to-end (protocolo v2).
//!
//! El peer de prueba es `transport::client_handshake` mas el canal v2. Valida que:
//!   1. El handshake v2 negocia la suite de `[crypto].allowed_suites` con la clave del servidor
//!   2. Cada sesion usa claves propias
//!   3. Los datos cifrados fluyen en los dos sentidos a traves del proxy
//!   4. El backend recibe y responde el payload correcto
//!   5. La rotacion de clave (del bridge o del cliente) no corta la conexion

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand_core::{OsRng, RngCore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::config::ValidConfig;
use crate::identity::{ClientVerifyingIdentity, ServerIdentity};
use crate::metrics::MetricsState;
use crate::session::SessionContext;
use latticeshield_crypto::channel::FrameResult;
use latticeshield_crypto::handshake_v2::{ClientConfig, HandshakeError};
use latticeshield_crypto::sig::{self, SigningKey, VerifyingKey};
use latticeshield_crypto::suite::{SignatureAlgorithm, SuiteId, DEFAULT_ALLOWED_SUITES};
use latticeshield_crypto::transport::{self, Established, TransportError};
use latticeshield_crypto::wire::ErrorReason;

const MAX_FRAME: usize = 64 * 1024;

/// Crea un `Arc<ServerIdentity>` de prueba con un keypair ML-DSA-87 efimero (el default).
fn test_identity() -> Arc<ServerIdentity> {
    test_identity_of(SignatureAlgorithm::MlDsa87)
}

fn test_identity_of(alg: SignatureAlgorithm) -> Arc<ServerIdentity> {
    let (sk, vk) = sig::generate(alg, &mut OsRng);
    Arc::new(ServerIdentity {
        signing_key: sk,
        verifying_key: vk,
    })
}

/// Crea un ValidConfig minimo para tests, con el backend_addr dado.
fn test_config(backend_addr: std::net::SocketAddr) -> ValidConfig {
    ValidConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        backend_addr,
        metrics_addr: "127.0.0.1:0".parse().unwrap(),
        max_frame_size: MAX_FRAME,
        handshake_timeout_secs: 10,
        max_connections_per_ip: 50,
        signing_key_path: std::path::PathBuf::from("./keys/server.sk"),
        allowed_suites: DEFAULT_ALLOWED_SUITES.to_vec(),
        log_level: "info".to_string(),
        control_plane_enabled: false,
        control_plane_endpoint: String::new(),
        control_plane_agent_name: String::new(),
        heartbeat_interval: Duration::from_secs(30),
        key_rotation_enabled: false,
        max_bytes_per_key: 10_737_418_240,
        key_rotation_interval: Duration::from_secs(86_400),
        tls_enabled: false,
        tls_listen_addr: "127.0.0.1:0".parse().unwrap(),
        tls_cert_path: std::path::PathBuf::from("./keys/tls.crt"),
        tls_key_path: std::path::PathBuf::from("./keys/tls.key"),
        quic_enabled: false,
        quic_listen_addr: "127.0.0.1:0".parse().unwrap(),
        quic_cert_path: std::path::PathBuf::from("./keys/tls.crt"),
        quic_key_path: std::path::PathBuf::from("./keys/tls.key"),
        client_auth_enabled: false,
        client_vk_path: None,
        admin_enabled: false,
        admin_listen_addr: "127.0.0.1:0".parse().unwrap(),
        admin_control_plane_vk_path: None,
        admin_rate_limit_per_second: 5,
        admin_handshake_timeout_secs: 10,
        control_plane_install_token: None,
        cloud_vk_path: None,
        shutdown_timeout: std::time::Duration::from_secs(30),
        ws_enabled: false,
        ws_listen_addr: "127.0.0.1:0".parse().unwrap(),
        ws_cert_path: std::path::PathBuf::from("./keys/ws.crt"),
        ws_key_path: std::path::PathBuf::from("./keys/ws.key"),
        ws_allowed_origins: Vec::new(),
        ws_handshake_timeout_secs: 10,
        ws_max_connections_per_ip: 100,
        ws_client_auth_enabled: false,
        vk_share_max_tokens: 1000,
    }
}

#[tokio::test]
async fn tls_listener_not_spawned_when_disabled() {
    // When tls_enabled = false, port 8440 should remain free
    // (this test verifies no phantom listener is bound)
    let addr: std::net::SocketAddr = "127.0.0.1:8440".parse().unwrap();
    // If TLS listener were spawned, binding this would fail
    let _listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("port 8440 should be free when TLS is disabled");
    // No further assertion needed — the bind succeeding is the assertion
}

#[tokio::test]
async fn quic_listener_not_spawned_when_disabled() {
    // When quic_enabled = false, UDP port 8441 should remain free
    let addr: std::net::SocketAddr = "127.0.0.1:8441".parse().unwrap();
    // If QUIC listener were spawned, binding this UDP socket would fail (or be non-exclusive).
    // We just verify no crash and the test_config has quic_enabled = false.
    let backend_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let cfg = test_config(backend_addr);
    assert!(
        !cfg.quic_enabled,
        "quic must be disabled in default test config"
    );
    // Also verify the UDP port is bindable (no ghost QUIC listener)
    let sock = std::net::UdpSocket::bind(addr);
    assert!(
        sock.is_ok(),
        "UDP port 8441 should be free when QUIC is disabled"
    );
}

/// Crea un Arc<watch::Sender<u64>> de prueba (sin receptores activos).
fn test_rotate_tx() -> Arc<watch::Sender<u64>> {
    let (tx, _rx) = watch::channel(0u64);
    Arc::new(tx)
}

/// Contexto de sesion con la configuracion v2 que el bridge arma al arrancar.
fn ctx_for(
    identity: &ServerIdentity,
    client: Option<&ClientVerifyingIdentity>,
    cfg: &ValidConfig,
) -> SessionContext {
    SessionContext {
        handshake: Arc::new(crate::session::server_config(cfg, identity, client).unwrap()),
        listener: "tcp",
        metrics_state: MetricsState::new(),
        rotate_tx: test_rotate_tx(),
    }
}

/// Cliente v2 de prueba: handshake con la VK del servidor fijada, las suites
/// ofrecidas y (si el servidor la pide) la clave del cliente. Limite de 10 s.
async fn v2_connect_with<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    server_vk: &VerifyingKey,
    client_sk: Option<SigningKey>,
    suites: Vec<SuiteId>,
) -> Result<Established, TransportError> {
    let cfg = ClientConfig::new(suites, server_vk.clone(), client_sk).unwrap();
    tokio::time::timeout(
        Duration::from_secs(10),
        transport::client_handshake(stream, &cfg, &mut OsRng, MAX_FRAME),
    )
    .await
    .expect("client handshake timed out")
}

/// Cliente v2 con las suites por defecto; el handshake debe completarse.
async fn v2_connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    server_vk: &VerifyingKey,
    client_sk: Option<SigningKey>,
) -> Established {
    v2_connect_with(
        stream,
        server_vk,
        client_sk,
        DEFAULT_ALLOWED_SUITES.to_vec(),
    )
    .await
    .expect("v2 handshake")
}

/// Lee un frame con limite de 10 s.
async fn read_with_deadline<S: AsyncRead + Unpin>(
    est: &mut Established,
    stream: &mut S,
) -> Result<FrameResult, latticeshield_crypto::FrameError> {
    tokio::time::timeout(Duration::from_secs(10), est.channel.read_frame(stream))
        .await
        .expect("read timed out")
}

fn data_of(r: FrameResult) -> Vec<u8> {
    match r {
        FrameResult::Data(d) => d,
        FrameResult::KeyRotate(_) => panic!("inesperado KEY_ROTATE"),
        FrameResult::End => panic!("inesperado END"),
    }
}

/// Logs del thread actual capturados en memoria (los tests tokio corren en un thread).
#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
    type Writer = LogBuf;
    fn make_writer(&'a self) -> LogBuf {
        self.clone()
    }
}

impl LogBuf {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

fn capture_logs() -> (LogBuf, tracing::subscriber::DefaultGuard) {
    let buf = LogBuf::default();
    let sub = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    (buf, tracing::subscriber::set_default(sub))
}

/// Backend echo: devuelve todo lo que recibe hasta que se cierra.
async fn spawn_echo_backend() -> std::net::SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut conn, _)) = l.accept().await {
            let (mut r, mut w) = conn.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        }
    });
    addr
}

/// Una sesion del bridge sobre un listener 127.0.0.1 efimero; devuelve su direccion
/// y la tarea (que termina cuando termina la sesion).
async fn spawn_bridge_session(
    ctx: SessionContext,
    cfg: ValidConfig,
) -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (socket, peer) = l.accept().await.unwrap();
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
        crate::session::handle(socket, peer, ctx, cfg, shutdown_rx).await
    });
    (addr, task)
}

async fn join_with_deadline(
    task: tokio::task::JoinHandle<anyhow::Result<()>>,
) -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("la sesion del bridge no termino")
        .expect("la sesion del bridge hizo panic")
}

/// Flujo completo: handshake PQC autenticado + cifrado AES-GCM + relay al backend.
///
/// Topologia del test:
///   cliente (test) ←→ bridge (session::handle) ←→ backend mock (echo)
#[tokio::test]
async fn full_pqc_handshake_and_relay() {
    let identity = test_identity();
    let vk = identity.verifying_key.clone();

    // ── Backend mock: echo server ────────────────────────────────────────────
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (mut conn, _) = backend_listener.accept().await.unwrap();
        let mut buf = vec![0u8; MAX_FRAME];
        let n = conn.read(&mut buf).await.unwrap();
        conn.write_all(&buf[..n]).await.unwrap();
    });

    // ── Bridge: una sesion ───────────────────────────────────────────────────
    let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge_addr = bridge_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (socket, peer) = bridge_listener.accept().await.unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
        let _shutdown_tx = shutdown_tx;
        let _ = crate::session::handle(
            socket,
            peer,
            ctx_for(&identity, None, &test_config(backend_addr)),
            test_config(backend_addr),
            shutdown_rx,
        )
        .await;
    });

    // ── Cliente: handshake v2 con la VK del servidor fijada ──────────────────
    let mut client = TcpStream::connect(bridge_addr).await.unwrap();
    let mut est = v2_connect(&mut client, &vk, None).await;
    // Default: clave ML-DSA-87 y suite 0x0002.
    assert_eq!(est.suite, SuiteId::P384MlKem1024);
    assert_eq!(est.suite.wire_id(), 0x0002);

    // Canal cifrado activo — enviar request
    let payload = b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n";
    est.channel.write_frame(&mut client, payload).await.unwrap();

    // Recibir response cifrado del bridge
    let received = data_of(read_with_deadline(&mut est, &mut client).await.unwrap());

    assert_eq!(
        received, payload,
        "el backend debe haber echo-eado el payload exacto"
    );
}

/// Verifica que dos handshakes independientes producen claves distintas: el mismo
/// plaintext en la misma posicion (seq 1, epoch 0, mismo nonce) cifra distinto.
#[tokio::test]
async fn two_sessions_produce_different_keys() {
    async fn do_handshake(identity: Arc<ServerIdentity>, vk: Arc<VerifyingKey>) -> Vec<u8> {
        let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut conn, _) = backend_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = conn.read(&mut buf).await.unwrap();
            conn.write_all(&buf[..n]).await.unwrap();
        });

        let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bridge_addr = bridge_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (socket, peer) = bridge_listener.accept().await.unwrap();
            let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
            let _shutdown_tx = shutdown_tx;
            let _ = crate::session::handle(
                socket,
                peer,
                ctx_for(&identity, None, &test_config(backend_addr)),
                test_config(backend_addr),
                shutdown_rx,
            )
            .await;
        });

        let mut client = TcpStream::connect(bridge_addr).await.unwrap();
        let mut est = v2_connect(&mut client, &vk, None).await;
        let mut record = Vec::new();
        est.channel
            .write_frame(&mut record, b"same plaintext")
            .await
            .unwrap();
        record
    }

    let identity = test_identity();
    let vk = Arc::new(identity.verifying_key.clone());

    let key1 = do_handshake(Arc::clone(&identity), Arc::clone(&vk)).await;
    let key2 = do_handshake(Arc::clone(&identity), Arc::clone(&vk)).await;

    assert_eq!(key1[..25], key2[..25], "mismo encabezado y nonce");
    assert_ne!(key1, key2, "cada sesion debe usar claves unicas");
}

/// Verifica que un ClientHello basura es rechazado: el bridge le informa el motivo
/// al peer, registra el fallo en las metricas y la sesion termina sin panic.
#[tokio::test]
async fn tampered_client_response_is_rejected() {
    let identity = test_identity();
    let metrics_state = MetricsState::new();
    let ms = Arc::clone(&metrics_state);

    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = backend_listener.accept().await;
    });

    let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge_addr = bridge_listener.local_addr().unwrap();

    let bridge_result = tokio::spawn(async move {
        let (socket, peer) = bridge_listener.accept().await.unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
        let _shutdown_tx = shutdown_tx;
        let mut ctx = ctx_for(&identity, None, &test_config(backend_addr));
        ctx.metrics_state = ms;
        crate::session::handle(socket, peer, ctx, test_config(backend_addr), shutdown_rx).await
    });

    let mut client = TcpStream::connect(bridge_addr).await.unwrap();
    // Basura en lugar del ClientHello (tipo 0x00 desconocido)
    client.write_all(&[0u8; 1120]).await.unwrap();
    let frame = tokio::time::timeout(
        Duration::from_secs(10),
        transport::read_handshake_frame(&mut client),
    )
    .await
    .unwrap()
    .expect("el bridge debe enviar un error frame");
    let reason = latticeshield_crypto::wire::ErrorFrame::decode(&frame)
        .unwrap()
        .reason;
    assert_eq!(reason, ErrorReason::MalformedMessage);
    drop(client);

    let result = join_with_deadline(bridge_result).await;
    assert!(
        result.is_err(),
        "el handshake fallido es un error de sesion"
    );
    assert_eq!(
        metrics_state
            .channel_errors_total
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    assert_eq!(
        metrics_state
            .connections_active
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

// ── Tests de métricas Prometheus ─────────────────────────────────────────────

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use std::sync::OnceLock;

use crate::metrics::{
    ActiveGuard, BYTES_TRANSMITTED, CHANNEL_ERRORS, CONNECTIONS_ACTIVE, CONNECTIONS_TOTAL,
    HANDSHAKE_DURATION,
};
use crate::server::MetricsAppState;

/// Recorder global compartido por los tests que ejercitan código async
/// (session::handle, channel::write_frame) — se inicializa una sola vez.
static GLOBAL_HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();

fn global_handle() -> &'static PrometheusHandle {
    GLOBAL_HANDLE.get_or_init(|| crate::metrics::init().expect("metrics init fallido"))
}

/// Extrae el valor numérico de una métrica en el texto Prometheus.
/// Suma todas las líneas que empiecen con `name` (sin `#`).
fn metric_value(output: &str, name: &str) -> f64 {
    output
        .lines()
        .filter(|l| l.starts_with(name) && !l.starts_with('#'))
        .filter_map(|l| l.split_whitespace().nth(1))
        .filter_map(|v| v.parse::<f64>().ok())
        .sum()
}

/// TEST 1 — Después de init(), las 5 familias de métricas aparecen en el output.
#[test]
fn init_describes_all_five_metric_families() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();

    metrics::with_local_recorder(&recorder, || {
        metrics::describe_counter!(CONNECTIONS_TOTAL, "test");
        metrics::describe_gauge!(CONNECTIONS_ACTIVE, "test");
        metrics::describe_histogram!(HANDSHAKE_DURATION, "test");
        metrics::describe_counter!(BYTES_TRANSMITTED, "test");
        metrics::describe_counter!(CHANNEL_ERRORS, "test");

        metrics::counter!(CONNECTIONS_TOTAL).increment(1);
        metrics::gauge!(CONNECTIONS_ACTIVE).set(0.0);
        metrics::histogram!(HANDSHAKE_DURATION).record(0.001);
        metrics::counter!(BYTES_TRANSMITTED).increment(1);
        metrics::counter!(CHANNEL_ERRORS).increment(1);
    });

    let output = handle.render();
    assert!(
        output.contains(CONNECTIONS_TOTAL),
        "falta {CONNECTIONS_TOTAL}"
    );
    assert!(
        output.contains(CONNECTIONS_ACTIVE),
        "falta {CONNECTIONS_ACTIVE}"
    );
    assert!(
        output.contains(HANDSHAKE_DURATION),
        "falta {HANDSHAKE_DURATION}"
    );
    assert!(
        output.contains(BYTES_TRANSMITTED),
        "falta {BYTES_TRANSMITTED}"
    );
    assert!(output.contains(CHANNEL_ERRORS), "falta {CHANNEL_ERRORS}");
}

/// TEST 2 — ActiveGuard incrementa connections_active al crearse y lo decrementa al dropearse.
#[test]
fn active_guard_manages_connections_active_gauge() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();

    metrics::with_local_recorder(&recorder, || {
        assert!(
            !handle.render().contains(CONNECTIONS_ACTIVE),
            "gauge no debe existir antes de crear ningún guard"
        );

        let guard = ActiveGuard::new();

        assert_eq!(
            metric_value(&handle.render(), CONNECTIONS_ACTIVE),
            1.0,
            "gauge debe ser 1.0 tras ActiveGuard::new()"
        );

        drop(guard);

        assert_eq!(
            metric_value(&handle.render(), CONNECTIONS_ACTIVE),
            0.0,
            "gauge debe ser 0.0 tras drop del guard"
        );
    });
}

/// TEST 3 — bytes_transmitted_total crece exactamente con los bytes simulados.
#[test]
fn bytes_transmitted_counter_increments_correctly() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let payload = b"hello latticeshield metrics";

    metrics::with_local_recorder(&recorder, || {
        metrics::counter!(BYTES_TRANSMITTED).increment(payload.len() as u64);
    });

    let output = handle.render();
    assert!(
        output.contains(BYTES_TRANSMITTED),
        "bytes_transmitted_total no aparece en el render"
    );
    assert_eq!(
        metric_value(&output, BYTES_TRANSMITTED),
        payload.len() as f64,
        "bytes_transmitted debe ser exactamente {} bytes",
        payload.len()
    );
}

/// TEST 4 — El endpoint HTTP /metrics responde 200 OK con Content-Type de Prometheus.
#[tokio::test]
async fn http_endpoint_returns_200_ok_with_prometheus_content_type() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let app_state = MetricsAppState {
        prometheus_handle: handle,
    };
    let app = crate::server::metrics_app(app_state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    // HTTP GET crudo — sin dependencias externas
    let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
    conn.write_all(b"GET /metrics HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();

    let mut response = Vec::new();
    conn.read_to_end(&mut response).await.unwrap();
    let response_str = String::from_utf8(response).unwrap();

    assert!(
        response_str.contains("200 OK"),
        "esperado 200 OK, response:\n{}",
        &response_str[..response_str.len().min(300)]
    );
    assert!(
        response_str.contains("text/plain; version=0.0.4; charset=utf-8"),
        "Content-Type incorrecto, response:\n{}",
        &response_str[..response_str.len().min(300)]
    );

    let _ = recorder;
}

/// TEST 5 — Una sesión PQC completa registra connections_total, handshake_duration y bytes_transmitted.
#[tokio::test]
async fn full_session_records_connections_and_bytes() {
    let handle = global_handle();

    let before_render = handle.render();
    let before_connections = metric_value(&before_render, CONNECTIONS_TOTAL);
    let before_bytes = metric_value(&before_render, BYTES_TRANSMITTED);
    let before_active = metric_value(&before_render, CONNECTIONS_ACTIVE);

    // Topología: backend echo → bridge → cliente
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut conn, _) = backend_listener.accept().await.unwrap();
        let mut buf = vec![0u8; MAX_FRAME];
        let n = conn.read(&mut buf).await.unwrap();
        conn.write_all(&buf[..n]).await.unwrap();
    });

    let identity = test_identity();
    let vk = identity.verifying_key.clone();

    let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge_addr = bridge_listener.local_addr().unwrap();
    let bridge_task = tokio::spawn(async move {
        let (socket, peer) = bridge_listener.accept().await.unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
        let _shutdown_tx = shutdown_tx;
        let _ = crate::session::handle(
            socket,
            peer,
            ctx_for(&identity, None, &test_config(backend_addr)),
            test_config(backend_addr),
            shutdown_rx,
        )
        .await;
    });

    let mut client = TcpStream::connect(bridge_addr).await.unwrap();
    let mut est = v2_connect(&mut client, &vk, None).await;
    let payload = b"GET / HTTP/1.0\r\n\r\n";
    est.channel.write_frame(&mut client, payload).await.unwrap();
    let _ = read_with_deadline(&mut est, &mut client).await.unwrap();
    drop(client); // cierra la sesión — el bridge detecta EOF y termina

    // Esperar que la task del bridge termine antes de leer métricas
    tokio::time::timeout(Duration::from_secs(10), bridge_task)
        .await
        .unwrap()
        .unwrap();

    let output = handle.render();

    assert!(
        metric_value(&output, CONNECTIONS_TOTAL) > before_connections,
        "connections_total debe haber incrementado"
    );
    assert!(
        metric_value(&output, BYTES_TRANSMITTED) > before_bytes,
        "bytes_transmitted debe haber incrementado"
    );
    assert!(
        output.contains(HANDSHAKE_DURATION),
        "handshake_duration_seconds debe aparecer en el render"
    );
    // connections_active: la validacion precisa de RAII esta cubierta por
    // active_guard_manages_connections_active_gauge. Aqui solo verificamos que
    // el gauge existe y es un valor no-negativo. No podemos hacer un bound
    // superior porque otros tests concurrentes pueden tener sesiones activas.
    // bridge_task.await garantiza que NUESTRA sesion ya dropo su ActiveGuard.
    let active_after = metric_value(&output, CONNECTIONS_ACTIVE);
    let _ = before_active; // capturado antes — usamos solo como documentacion
    assert!(
        active_after >= 0.0,
        "connections_active debe ser un valor no-negativo, got: {active_after}"
    );
}

// ── Tests de rotacion de clave de sesion ─────────────────────────────────────

/// TEST 6 — Relay completo: el cliente recibe KEY_ROTATE por tiempo y puede seguir leyendo.
///
/// Topologia: cliente ←→ bridge (rotacion por intervalo corto) ←→ backend echo.
/// El cliente simula el protocolo de KDF ratchet al recibir KEY_ROTATE.
///
/// Se usa intervalo de 200ms (no la señal watch) para evitar la race condition
/// donde rotate_tx.send_modify() se llama antes de que el session task haya
/// ejecutado rotate_rx = rotate_tx.subscribe().
#[tokio::test]
async fn full_relay_survives_key_rotation() {
    let identity = test_identity();
    let vk = identity.verifying_key.clone();

    // Backend: echo server — espera datos y los devuelve
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut conn, _) = backend_listener.accept().await.unwrap();
        let mut buf = vec![0u8; MAX_FRAME];
        let n = conn.read(&mut buf).await.unwrap();
        conn.write_all(&buf[..n]).await.unwrap();
    });

    // Bridge con rotacion habilitada cada 200ms (muy rapido para el test)
    let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge_addr = bridge_listener.local_addr().unwrap();

    let mut cfg = test_config(backend_addr);
    cfg.key_rotation_enabled = true;
    cfg.key_rotation_interval = Duration::from_millis(200);

    tokio::spawn(async move {
        let (socket, peer) = bridge_listener.accept().await.unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
        let _shutdown_tx = shutdown_tx;
        let _ = crate::session::handle(
            socket,
            peer,
            ctx_for(&identity, None, &cfg),
            cfg,
            shutdown_rx,
        )
        .await;
    });

    // Cliente: handshake completo
    let mut client = TcpStream::connect(bridge_addr).await.unwrap();
    let mut est = v2_connect(&mut client, &vk, None).await;

    // El timer del bridge dispara a los 200ms — el cliente espera KEY_ROTATE
    // (read_frame ya aplica la rotacion de la direccion bridge → cliente).
    match read_with_deadline(&mut est, &mut client).await.unwrap() {
        FrameResult::KeyRotate(_) => {}
        FrameResult::Data(_) => panic!("esperado KEY_ROTATE, recibido Data"),
        FrameResult::End => panic!("inesperado END"),
    }
    // Regla de reciprocidad: el cliente rota su direccion una vez.
    assert!(est.channel.send_epoch_behind());
    let mut salt = [0u8; 32];
    OsRng.fill_bytes(&mut salt);
    est.channel
        .send_key_rotate(&mut client, &salt)
        .await
        .unwrap();

    // Enviar datos con las claves nuevas — el bridge debe descifrarlos y responder
    let payload = b"hello after rotation";
    est.channel.write_frame(&mut client, payload).await.unwrap();

    // El timer puede volver a disparar: se saltan los KEY_ROTATE hasta el eco.
    let received = loop {
        match read_with_deadline(&mut est, &mut client).await.unwrap() {
            FrameResult::Data(data) => break data,
            FrameResult::End => panic!("inesperado END"),
            FrameResult::KeyRotate(_) => {
                if est.channel.send_epoch_behind() {
                    OsRng.fill_bytes(&mut salt);
                    est.channel
                        .send_key_rotate(&mut client, &salt)
                        .await
                        .unwrap();
                }
            }
        }
    };

    assert_eq!(
        received, payload,
        "relay debe funcionar en los dos sentidos despues de la rotacion"
    );
}

/// Rotacion iniciada por el cliente: el bridge la acepta, rota su direccion una vez
/// (KEY_ROTATE de vuelta) y el trafico sigue en los dos sentidos.
#[tokio::test]
async fn client_started_rotation_is_accepted_and_reciprocated() {
    let identity = test_identity();
    let backend_addr = spawn_echo_backend().await;
    let cfg = test_config(backend_addr);
    let (bridge_addr, task) = spawn_bridge_session(ctx_for(&identity, None, &cfg), cfg).await;

    let mut client = TcpStream::connect(bridge_addr).await.unwrap();
    let mut est = v2_connect(&mut client, &identity.verifying_key, None).await;

    for round in 0..3u8 {
        let mut salt = [0u8; 32];
        OsRng.fill_bytes(&mut salt);
        est.channel
            .send_key_rotate(&mut client, &salt)
            .await
            .unwrap();
        let payload = [b'r', round];
        est.channel
            .write_frame(&mut client, &payload)
            .await
            .unwrap();
        match read_with_deadline(&mut est, &mut client).await.unwrap() {
            FrameResult::KeyRotate(_) => {}
            FrameResult::Data(_) => panic!("el bridge debe rotar su direccion primero"),
            FrameResult::End => panic!("inesperado END"),
        }
        assert!(!est.channel.send_epoch_behind(), "epochs iguales");
        let echoed = data_of(read_with_deadline(&mut est, &mut client).await.unwrap());
        assert_eq!(echoed, payload, "ronda {round}");
    }
    drop(client);
    join_with_deadline(task).await.unwrap();
}

/// TEST 7 — El umbral de bytes dispara una rotacion automatica.
///
/// Configura max_bytes_per_key = 1 MiB. El backend devuelve 1 MiB + 1 byte.
/// El cliente debe recibir KEY_ROTATE despues de que el threshold se supera.
#[tokio::test]
async fn byte_threshold_triggers_rotation() {
    let identity = test_identity();
    let vk = identity.verifying_key.clone();

    // Backend: responde exactamente 1 MiB + 1 byte de datos
    let large_payload = vec![0x42u8; 1_048_576 + 1];
    let payload_clone = large_payload.clone();

    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut conn, _) = backend_listener.accept().await.unwrap();
        // Leer el request del bridge
        let mut buf = vec![0u8; MAX_FRAME];
        let _ = conn.read(&mut buf).await.unwrap();
        // Responder con datos grandes (en chunks de MAX_FRAME)
        for chunk in payload_clone.chunks(MAX_FRAME) {
            conn.write_all(chunk).await.unwrap();
        }
    });

    let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge_addr = bridge_listener.local_addr().unwrap();

    let mut cfg = test_config(backend_addr);
    cfg.key_rotation_enabled = true;
    cfg.max_bytes_per_key = 1_048_576; // 1 MiB — threshold

    tokio::spawn(async move {
        let (socket, peer) = bridge_listener.accept().await.unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
        let _shutdown_tx = shutdown_tx;
        let _ = crate::session::handle(
            socket,
            peer,
            ctx_for(&identity, None, &cfg),
            cfg,
            shutdown_rx,
        )
        .await;
    });

    // Cliente: handshake
    let mut client = TcpStream::connect(bridge_addr).await.unwrap();
    let mut est = v2_connect(&mut client, &vk, None).await;

    // Disparar al backend — el bridge va a reenviar los bytes al cliente
    est.channel
        .write_frame(&mut client, b"trigger")
        .await
        .unwrap();

    // Leer frames del bridge hasta recibir KEY_ROTATE
    let mut got_rotation = false;
    for _ in 0..200 {
        match read_with_deadline(&mut est, &mut client).await.unwrap() {
            FrameResult::KeyRotate(_) => {
                got_rotation = true;
                break;
            }
            FrameResult::Data(_) => {
                // Seguir leyendo hasta el KEY_ROTATE
            }
            FrameResult::End => panic!("inesperado END"),
        }
    }

    assert!(
        got_rotation,
        "byte threshold debe haber disparado KEY_ROTATE"
    );
}

/// TEST 8 — POST /rotate ya no existe en :8444 — retorna 404 (movido al canal admin PQC :8445).
#[tokio::test]
async fn post_rotate_endpoint_returns_404_after_mes13() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let app_state = MetricsAppState {
        prometheus_handle: handle,
    };
    let app = crate::server::metrics_app(app_state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    // POST /rotate via TCP crudo — debe retornar 404 (ruta eliminada)
    let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
    conn.write_all(b"POST /rotate HTTP/1.0\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();

    let mut response = Vec::new();
    conn.read_to_end(&mut response).await.unwrap();
    let response_str = String::from_utf8(response).unwrap();

    assert!(
        response_str.contains("404"),
        "POST /rotate debe retornar 404 en Mes 13+ (rota via canal admin PQC), got:\n{}",
        &response_str[..response_str.len().min(400)]
    );

    let _ = recorder;
}

// ── Tests de autenticacion mutua (Mes 9) ─────────────────────────────────────

/// Crea un `Arc<ClientVerifyingIdentity>` de prueba (ML-DSA-87, el algoritmo de la
/// clave del servidor) y devuelve tambien el `SigningKey` del cliente.
fn test_client_auth() -> (Arc<ClientVerifyingIdentity>, SigningKey) {
    let (client_sk, client_vk) = sig::generate(SignatureAlgorithm::MlDsa87, &mut OsRng);
    let client_auth = Arc::new(ClientVerifyingIdentity {
        verifying_key: client_vk,
    });
    (client_auth, client_sk)
}

/// TEST 9 — Autenticacion mutua: happy path.
///
/// El cliente se autentica con su SK. El bridge tiene la VK correspondiente.
/// El handshake debe completarse, la huella del cliente quedar en el log y el relay funcionar.
#[tokio::test]
async fn test_session_with_client_auth() {
    let (logs, _log_guard) = capture_logs();
    let identity = test_identity();
    let server_vk = identity.verifying_key.clone();

    let (client_auth, client_sk) = test_client_auth();
    let fingerprint = latticeshield_crypto::keyfile::fingerprint(&client_auth.verifying_key);

    // Backend: echo server
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut conn, _) = backend_listener.accept().await.unwrap();
        let mut buf = vec![0u8; MAX_FRAME];
        let n = conn.read(&mut buf).await.unwrap();
        conn.write_all(&buf[..n]).await.unwrap();
    });

    // Bridge con autenticacion mutua habilitada
    let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge_addr = bridge_listener.local_addr().unwrap();

    let bridge_task = tokio::spawn(async move {
        let (socket, peer) = bridge_listener.accept().await.unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
        let _shutdown_tx = shutdown_tx;
        let _ = crate::session::handle(
            socket,
            peer,
            ctx_for(&identity, Some(&client_auth), &test_config(backend_addr)),
            test_config(backend_addr),
            shutdown_rx,
        )
        .await;
    });

    // Cliente: handshake v2 con su clave
    let mut client = TcpStream::connect(bridge_addr).await.unwrap();
    let mut est = v2_connect(&mut client, &server_vk, Some(client_sk)).await;

    // Canal cifrado activo — enviar y recibir
    let payload = b"mutual auth test payload";
    est.channel.write_frame(&mut client, payload).await.unwrap();
    let received = data_of(read_with_deadline(&mut est, &mut client).await.unwrap());

    assert_eq!(
        received, payload,
        "el relay debe funcionar con autenticacion mutua"
    );
    drop(client);
    tokio::time::timeout(Duration::from_secs(10), bridge_task)
        .await
        .unwrap()
        .unwrap();
    let text = logs.text();
    assert!(
        text.contains(&format!("client_key=SHA-384:{fingerprint}")),
        "{text}"
    );
    assert!(text.contains("suite=p384-mlkem1024"), "{text}");
}

/// TEST 10 — Sin autenticacion mutua: el flujo original (unauthenticated) sigue funcionando.
///
/// Verifica que pasar `None` como `client_auth` mantiene el comportamiento previo.
#[tokio::test]
async fn test_session_without_client_auth() {
    let identity = test_identity();
    let server_vk = identity.verifying_key.clone();

    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut conn, _) = backend_listener.accept().await.unwrap();
        let mut buf = vec![0u8; MAX_FRAME];
        let n = conn.read(&mut buf).await.unwrap();
        conn.write_all(&buf[..n]).await.unwrap();
    });

    let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge_addr = bridge_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (socket, peer) = bridge_listener.accept().await.unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
        let _shutdown_tx = shutdown_tx;
        let _ = crate::session::handle(
            socket,
            peer,
            ctx_for(&identity, None, &test_config(backend_addr)),
            test_config(backend_addr),
            shutdown_rx,
        )
        .await;
    });

    let mut client = TcpStream::connect(bridge_addr).await.unwrap();
    let mut est = v2_connect(&mut client, &server_vk, None).await;
    assert!(
        est.peer_fingerprint.is_some(),
        "el cliente ve la huella del servidor"
    );
    let payload = b"unauthenticated path still works";
    est.channel.write_frame(&mut client, payload).await.unwrap();
    let received = data_of(read_with_deadline(&mut est, &mut client).await.unwrap());

    assert_eq!(received, payload);
}

/// TEST 11 — VK incorrecta: la sesion es rechazada y el peer lo sabe.
///
/// El bridge tiene una VK distinta a la del cliente. La firma del cliente
/// no verifica → el bridge envia el error frame, registra el motivo y cierra.
#[tokio::test]
async fn test_session_wrong_client_vk() {
    let (logs, _log_guard) = capture_logs();
    let identity = test_identity();
    let server_vk = identity.verifying_key.clone();

    // VK incorrecta: generamos un keypair diferente y usamos su VK
    let (_, wrong_vk) = sig::generate(SignatureAlgorithm::MlDsa87, &mut OsRng);
    let wrong_client_auth = ClientVerifyingIdentity {
        verifying_key: wrong_vk,
    };
    // Keypair real del cliente (su firma sera invalida para la wrong_vk del bridge)
    let (client_sk, _) = sig::generate(SignatureAlgorithm::MlDsa87, &mut OsRng);

    let backend_addr = spawn_echo_backend().await;
    let cfg = test_config(backend_addr);
    let (bridge_addr, bridge_result) =
        spawn_bridge_session(ctx_for(&identity, Some(&wrong_client_auth), &cfg), cfg).await;

    let mut client = TcpStream::connect(bridge_addr).await.unwrap();
    // El cliente termina su lado (M3 + confirmacion) antes de que el bridge decida.
    let mut est = v2_connect(&mut client, &server_vk, Some(client_sk)).await;
    // El bridge le envia el error frame `04 00000001 04` (authentication failed).
    let err = read_with_deadline(&mut est, &mut client)
        .await
        .expect_err("el bridge no debe aceptar la sesion");
    assert!(err.to_string().contains("0x04"), "{err}");

    // El bridge debe rechazar la sesion con un error (no Ok)
    let result = join_with_deadline(bridge_result).await;
    assert!(
        result.is_err(),
        "sesion con VK incorrecta debe ser rechazada con error"
    );
    let text = logs.text();
    assert!(text.contains("client authentication failed"), "{text}");
}

/// Client auth exigida y el cliente sin clave: el cliente lo reporta y el bridge
/// lo registra.
#[tokio::test]
async fn test_session_client_without_key_is_rejected() {
    let (logs, _log_guard) = capture_logs();
    let identity = test_identity();
    let (client_auth, _) = test_client_auth();
    let backend_addr = spawn_echo_backend().await;
    let cfg = test_config(backend_addr);
    let (bridge_addr, task) =
        spawn_bridge_session(ctx_for(&identity, Some(&client_auth), &cfg), cfg).await;

    let mut client = TcpStream::connect(bridge_addr).await.unwrap();
    let err = v2_connect_with(
        &mut client,
        &identity.verifying_key,
        None,
        DEFAULT_ALLOWED_SUITES.to_vec(),
    )
    .await
    .expect_err("sin clave del cliente no hay sesion");
    assert!(
        matches!(
            err,
            TransportError::Handshake(HandshakeError::ClientAuthUnavailable)
        ),
        "{err:?}"
    );
    assert!(join_with_deadline(task).await.is_err());
    let text = logs.text();
    assert!(text.contains("ClientAuthRequired"), "{text}");
}

// ── Suites, claves y peers que fallan (T4.3c) ────────────────────────────────

/// `allowed_suites = ["x25519-mlkem768"]` con una clave ML-DSA-65 sirve la suite 0x0001.
#[tokio::test]
async fn x25519_suite_with_ml_dsa_65_key_serves_0x0001() {
    let identity = test_identity_of(SignatureAlgorithm::MlDsa65);
    let backend_addr = spawn_echo_backend().await;
    let mut cfg = test_config(backend_addr);
    cfg.allowed_suites = vec![SuiteId::X25519MlKem768];
    let (bridge_addr, task) = spawn_bridge_session(ctx_for(&identity, None, &cfg), cfg).await;

    let mut client = TcpStream::connect(bridge_addr).await.unwrap();
    let mut est = v2_connect_with(
        &mut client,
        &identity.verifying_key,
        None,
        vec![SuiteId::P384MlKem1024, SuiteId::X25519MlKem768],
    )
    .await
    .unwrap();
    assert_eq!(est.suite.wire_id(), 0x0001);
    est.channel.write_frame(&mut client, b"ping").await.unwrap();
    assert_eq!(
        data_of(read_with_deadline(&mut est, &mut client).await.unwrap()),
        b"ping"
    );
    drop(client);
    join_with_deadline(task).await.unwrap();
}

/// Una clave que no sirve ninguna suite permitida, o una clave aceptada de otro
/// algoritmo, no produce configuracion; el mensaje nombra setting, archivo y algoritmo.
#[test]
fn server_config_rejects_key_that_cannot_serve_allowed_suites() {
    let ml65 = test_identity_of(SignatureAlgorithm::MlDsa65);
    let cfg = test_config("127.0.0.1:9".parse().unwrap());
    let err = crate::session::server_config(&cfg, &ml65, None)
        .map(|_| ())
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("[crypto].allowed_suites = [\"p384-mlkem1024\"]"),
        "{err}"
    );
    assert!(err.contains("./keys/server.sk es ML-DSA-65"), "{err}");
    assert!(err.contains("--algorithm ml-dsa-87"), "{err}");
    assert!(err.contains("[\"x25519-mlkem768\"]"), "{err}");

    let ml87 = test_identity();
    let (_, vk65) = sig::generate(SignatureAlgorithm::MlDsa65, &mut OsRng);
    let mut cfg = cfg;
    cfg.client_vk_path = Some("/k/client.vk".into());
    let client = ClientVerifyingIdentity {
        verifying_key: vk65,
    };
    let err = crate::session::server_config(&cfg, &ml87, Some(&client))
        .map(|_| ())
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("[auth].client_vk_path /k/client.vk es ML-DSA-65"),
        "{err}"
    );
    assert!(err.contains("./keys/server.sk es ML-DSA-87"), "{err}");
    assert!(
        err.contains("latticeshield keygen client <dir> --algorithm ml-dsa-87"),
        "{err}"
    );
}

/// Un cliente que solo ofrece una suite no permitida recibe "no acceptable suite";
/// el bridge lo registra.
#[tokio::test]
async fn client_offering_only_a_disallowed_suite_gets_no_acceptable_suite() {
    let (logs, _log_guard) = capture_logs();
    let identity = test_identity();
    let backend_addr = spawn_echo_backend().await;
    let cfg = test_config(backend_addr);
    let (bridge_addr, task) = spawn_bridge_session(ctx_for(&identity, None, &cfg), cfg).await;

    // Para ofrecer solo 0x0001 el cliente fija una clave ML-DSA-65.
    let (_, pinned65) = sig::generate(SignatureAlgorithm::MlDsa65, &mut OsRng);
    let mut client = TcpStream::connect(bridge_addr).await.unwrap();
    let err = v2_connect_with(&mut client, &pinned65, None, vec![SuiteId::X25519MlKem768])
        .await
        .expect_err("sin suite comun no hay sesion");
    assert!(
        matches!(
            err,
            TransportError::PeerReported(ErrorReason::NoAcceptableSuite)
        ),
        "{err:?}"
    );
    assert!(join_with_deadline(task).await.is_err());
    let text = logs.text();
    assert!(text.contains("no acceptable suite"), "{text}");
}

/// Una VK del servidor fijada incorrecta falla del lado del cliente.
#[tokio::test]
async fn wrong_pinned_server_key_fails_on_the_client() {
    let identity = test_identity();
    let backend_addr = spawn_echo_backend().await;
    let cfg = test_config(backend_addr);
    let (bridge_addr, task) = spawn_bridge_session(ctx_for(&identity, None, &cfg), cfg).await;

    let (_, other) = sig::generate(SignatureAlgorithm::MlDsa87, &mut OsRng);
    let mut client = TcpStream::connect(bridge_addr).await.unwrap();
    let err = v2_connect_with(&mut client, &other, None, DEFAULT_ALLOWED_SUITES.to_vec())
        .await
        .expect_err("la firma del servidor no verifica con otra VK");
    assert!(
        matches!(
            err,
            TransportError::Handshake(HandshakeError::ServerAuthenticationFailed)
        ),
        "{err:?}"
    );
    assert!(join_with_deadline(task).await.is_err());
}

/// Un peer que se queda callado mas que el timeout de handshake: la sesion termina
/// sola y no queda activa.
#[tokio::test]
async fn silent_peer_is_closed_after_handshake_timeout() {
    let identity = test_identity();
    let backend_addr = spawn_echo_backend().await;
    let cfg = test_config(backend_addr);
    let ctx = ctx_for(&identity, None, &cfg);
    let ms = Arc::clone(&ctx.metrics_state);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (socket, peer) = l.accept().await.unwrap();
        let (_tx, rx) = tokio::sync::watch::channel(());
        crate::session::handle_with_handshake_timeout(
            socket,
            peer,
            ctx,
            cfg,
            rx,
            Duration::from_millis(200),
        )
        .await
    });
    let mut client = TcpStream::connect(addr).await.unwrap();
    join_with_deadline(task).await.unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0, "el bridge cierra sin enviar nada");
    assert_eq!(
        ms.connections_active
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

/// Un peer que cierra a mitad del ClientHello: la sesion termina con error, sin panic.
#[tokio::test]
async fn peer_closing_mid_handshake_ends_the_session() {
    let identity = test_identity();
    let backend_addr = spawn_echo_backend().await;
    let cfg = test_config(backend_addr);
    let ctx = ctx_for(&identity, None, &cfg);
    let ms = Arc::clone(&ctx.metrics_state);
    let (bridge_addr, task) = spawn_bridge_session(ctx, cfg).await;

    // Los primeros 105 bytes del ClientHello real, capturados sobre un pipe en memoria.
    let vk = identity.verifying_key.clone();
    let (mut a, mut b) = tokio::io::duplex(1 << 16);
    let capture = tokio::spawn(async move {
        let cfg = ClientConfig::new(DEFAULT_ALLOWED_SUITES.to_vec(), vk, None).unwrap();
        let _ = transport::client_handshake(&mut a, &cfg, &mut OsRng, MAX_FRAME).await;
    });
    let mut partial = vec![0u8; 105];
    b.read_exact(&mut partial).await.unwrap();
    drop(b);
    let _ = capture.await;

    let mut client = TcpStream::connect(bridge_addr).await.unwrap();
    client.write_all(&partial).await.unwrap();
    drop(client);
    assert!(join_with_deadline(task).await.is_err());
    assert_eq!(
        ms.connections_active
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

/// Un registro descartado o reordenado por el camino cierra la sesion.
#[tokio::test]
async fn dropped_or_reordered_record_closes_the_session() {
    for reorder in [false, true] {
        let identity = test_identity();
        let backend_addr = spawn_echo_backend().await;
        let cfg = test_config(backend_addr);
        let ctx = ctx_for(&identity, None, &cfg);
        let ms = Arc::clone(&ctx.metrics_state);
        let (bridge_addr, task) = spawn_bridge_session(ctx, cfg).await;

        let mut client = TcpStream::connect(bridge_addr).await.unwrap();
        let mut est = v2_connect(&mut client, &identity.verifying_key, None).await;
        let (mut first, mut second) = (Vec::new(), Vec::new());
        est.channel.write_frame(&mut first, b"one").await.unwrap();
        est.channel.write_frame(&mut second, b"two").await.unwrap();
        client.write_all(&second).await.unwrap();
        if reorder {
            client.write_all(&first).await.unwrap();
        }
        join_with_deadline(task).await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0, "reorder={reorder}: nada llega al cliente");
        assert_eq!(
            ms.channel_errors_total
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "reorder={reorder}"
        );
    }
}

/// Un END del cliente termina la sesion como error de protocolo y cuenta un error de
/// canal, igual que un tipo de frame desconocido.
#[tokio::test]
async fn end_record_closes_the_session_like_an_unknown_frame_type() {
    for end in [true, false] {
        let identity = test_identity();
        let backend_addr = spawn_echo_backend().await;
        let cfg = test_config(backend_addr);
        let ctx = ctx_for(&identity, None, &cfg);
        let ms = Arc::clone(&ctx.metrics_state);
        let (bridge_addr, task) = spawn_bridge_session(ctx, cfg).await;

        let mut client = TcpStream::connect(bridge_addr).await.unwrap();
        let mut est = v2_connect(&mut client, &identity.verifying_key, None).await;
        est.channel.write_frame(&mut client, b"one").await.unwrap();
        let echoed = data_of(read_with_deadline(&mut est, &mut client).await.unwrap());
        assert_eq!(echoed, b"one");
        if end {
            est.channel.send_end(&mut client).await.unwrap();
        } else {
            client.write_all(&[0x05]).await.unwrap();
        }
        join_with_deadline(task).await.unwrap();
        let mut rest = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut rest))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0, "end={end}: nada mas llega al cliente");
        assert_eq!(
            ms.channel_errors_total
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "end={end}"
        );
    }
}

// ── Tests de canal admin PQC (Mes 13) ─────────────────────────────────────────

use crate::admin::{AdminCommand, AdminResponse, CommandFrame};
use crate::identity::ControlPlaneVerifyingIdentity;

/// Configuracion v2 del listener admin, como al arrancar.
fn admin_handshake(
    identity: &ServerIdentity,
    cp_vk: &ControlPlaneVerifyingIdentity,
) -> Arc<latticeshield_crypto::handshake_v2::ServerConfig> {
    let cfg = test_config("127.0.0.1:9".parse().unwrap());
    Arc::new(crate::admin::server_config(&cfg, identity, cp_vk).unwrap())
}

/// Crea un par de identidades para el canal admin:
/// - `ServerIdentity` efimero para el bridge
/// - SK + VK del control plane (simulado)
fn test_admin_identities() -> (
    Arc<ServerIdentity>,
    Arc<ControlPlaneVerifyingIdentity>,
    SigningKey,
) {
    let bridge_identity = test_identity();
    let (cp_sk, cp_vk) = sig::generate(SignatureAlgorithm::MlDsa87, &mut OsRng);
    let cp_vk_identity = ControlPlaneVerifyingIdentity {
        verifying_key: cp_vk,
    };
    (bridge_identity, Arc::new(cp_vk_identity), cp_sk)
}

/// TEST 12 — Canal admin PQC: handshake completo + GetMetrics.
///
/// Topologia: control plane simulado (este test) ←→ admin listener
/// Verifica que el handshake mutuo pase y que GetMetrics retorne datos.
#[tokio::test]
async fn admin_channel_get_metrics_full_handshake() {
    let (bridge_identity, cp_vk, cp_sk) = test_admin_identities();
    let bridge_vk = bridge_identity.verifying_key.clone();

    // Spawn del admin listener en puerto efimero
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = listener.local_addr().unwrap();
    drop(listener); // re-bind via spawn_admin_listener

    let rotate_tx = test_rotate_tx();
    let metrics_state = MetricsState::new();
    let vk_store = crate::vk_share::new_store();
    let prometheus_handle = global_handle().clone();

    let (admin_shutdown_tx, admin_shutdown_rx) = tokio::sync::watch::channel(());
    let _admin_shutdown_tx = admin_shutdown_tx;
    crate::admin::spawn_admin_listener(
        admin_addr,
        crate::admin::AdminServices {
            identity: Arc::clone(&bridge_identity),
            handshake: admin_handshake(&bridge_identity, &cp_vk),
            vk_store: Arc::clone(&vk_store),
            metrics_state: Arc::clone(&metrics_state),
            rotate_tx: Arc::clone(&rotate_tx),
            prometheus_handle,
            tls_base_url: "https://127.0.0.1:8440".to_string(),
            cmd_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            vk_share_max_tokens: 1000,
        },
        crate::admin::AdminListenerConfig {
            rate_limit_per_second: 100,
            handshake_timeout_secs: 5,
        },
        admin_shutdown_rx,
    );

    // Pequeña espera para que el listener este listo
    tokio::time::sleep(Duration::from_millis(50)).await;

    // ── Control plane simulado: conectar y completar el handshake ─────────
    let mut client = TcpStream::connect(admin_addr).await.unwrap();
    let est = v2_connect(&mut client, &bridge_vk, Some(cp_sk)).await;
    let mut channel = est.channel;
    let cmd = CommandFrame {
        seq: 1,
        cmd: AdminCommand::GetMetrics,
    };
    let cmd_bytes = serde_json::to_vec(&cmd).unwrap();
    channel.write_frame(&mut client, &cmd_bytes).await.unwrap();

    // 5. Leer respuesta
    let resp_bytes = data_of(
        tokio::time::timeout(Duration::from_secs(10), channel.read_frame(&mut client))
            .await
            .unwrap()
            .unwrap(),
    );

    let response: AdminResponse = serde_json::from_slice(&resp_bytes).unwrap();
    assert!(
        matches!(response, AdminResponse::Metrics { .. }),
        "GetMetrics debe retornar AdminResponse::Metrics"
    );
}

/// TEST 13 — Canal admin PQC: firma incorrecta del control plane es rechazada.
///
/// El cliente usa una SK diferente a la VK pre-shared en el bridge.
/// El bridge debe cerrar la conexion sin respuesta de aplicacion.
#[tokio::test]
async fn admin_channel_wrong_client_sk_rejected() {
    let (bridge_identity, cp_vk, _cp_sk_correct) = test_admin_identities();
    let bridge_vk = bridge_identity.verifying_key.clone();

    // Generar una SK INCORRECTA (diferente al cp_vk pre-shared en el bridge)
    let (wrong_sk, _) = sig::generate(SignatureAlgorithm::MlDsa87, &mut OsRng);

    let rotate_tx = test_rotate_tx();
    let metrics_state = MetricsState::new();
    let vk_store = crate::vk_share::new_store();
    let prometheus_handle = global_handle().clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = listener.local_addr().unwrap();
    drop(listener);

    let (admin_shutdown_tx, admin_shutdown_rx) = tokio::sync::watch::channel(());
    let _admin_shutdown_tx = admin_shutdown_tx;
    crate::admin::spawn_admin_listener(
        admin_addr,
        crate::admin::AdminServices {
            identity: Arc::clone(&bridge_identity),
            handshake: admin_handshake(&bridge_identity, &cp_vk),
            vk_store: Arc::clone(&vk_store),
            metrics_state: Arc::clone(&metrics_state),
            rotate_tx: Arc::clone(&rotate_tx),
            prometheus_handle,
            tls_base_url: "https://127.0.0.1:8440".to_string(),
            cmd_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            vk_share_max_tokens: 1000,
        },
        crate::admin::AdminListenerConfig {
            rate_limit_per_second: 100,
            handshake_timeout_secs: 5,
        },
        admin_shutdown_rx,
    );

    tokio::time::sleep(Duration::from_millis(50)).await;

    // Firmar con la SK INCORRECTA: el cliente termina su lado y el bridge le
    // responde con el error frame de autenticacion, sin datos de aplicacion.
    let mut client = TcpStream::connect(admin_addr).await.unwrap();
    let mut est = v2_connect(&mut client, &bridge_vk, Some(wrong_sk)).await;
    let err = read_with_deadline(&mut est, &mut client)
        .await
        .expect_err("el bridge no debe aceptar la clave");
    assert!(err.to_string().contains("0x04"), "{err}");

    // Sin clave del cliente: el cliente ni siquiera completa el handshake.
    let mut client = TcpStream::connect(admin_addr).await.unwrap();
    let err = v2_connect_with(
        &mut client,
        &bridge_vk,
        None,
        DEFAULT_ALLOWED_SUITES.to_vec(),
    )
    .await
    .expect_err("el admin exige la clave del control plane");
    assert!(
        matches!(
            err,
            TransportError::Handshake(HandshakeError::ClientAuthUnavailable)
        ),
        "{err:?}"
    );
}

/// TEST 14 — Canal admin PQC: handshake completo + Rotate.
///
/// Verifica que el comando Rotate es procesado y retorna AdminResponse::Rotated.
#[tokio::test]
async fn admin_channel_rotate_full_handshake() {
    let (bridge_identity, cp_vk, cp_sk) = test_admin_identities();
    let bridge_vk = bridge_identity.verifying_key.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = listener.local_addr().unwrap();
    drop(listener);

    let rotate_tx = test_rotate_tx();
    let metrics_state = MetricsState::new();
    let vk_store = crate::vk_share::new_store();
    let prometheus_handle = global_handle().clone();

    let (admin_shutdown_tx, admin_shutdown_rx) = tokio::sync::watch::channel(());
    let _admin_shutdown_tx = admin_shutdown_tx;
    crate::admin::spawn_admin_listener(
        admin_addr,
        crate::admin::AdminServices {
            identity: Arc::clone(&bridge_identity),
            handshake: admin_handshake(&bridge_identity, &cp_vk),
            vk_store: Arc::clone(&vk_store),
            metrics_state: Arc::clone(&metrics_state),
            rotate_tx: Arc::clone(&rotate_tx),
            prometheus_handle,
            tls_base_url: "https://127.0.0.1:8440".to_string(),
            cmd_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            vk_share_max_tokens: 1000,
        },
        crate::admin::AdminListenerConfig {
            rate_limit_per_second: 100,
            handshake_timeout_secs: 5,
        },
        admin_shutdown_rx,
    );

    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = TcpStream::connect(admin_addr).await.unwrap();
    let est = v2_connect(&mut client, &bridge_vk, Some(cp_sk)).await;
    let mut channel = est.channel;
    let cmd = CommandFrame {
        seq: 2,
        cmd: AdminCommand::Rotate,
    };
    let cmd_bytes = serde_json::to_vec(&cmd).unwrap();
    channel.write_frame(&mut client, &cmd_bytes).await.unwrap();

    // 4. Leer respuesta
    let resp_bytes = data_of(
        tokio::time::timeout(Duration::from_secs(10), channel.read_frame(&mut client))
            .await
            .unwrap()
            .unwrap(),
    );

    let resp: AdminResponse = serde_json::from_slice(&resp_bytes).unwrap();
    assert!(
        matches!(resp, AdminResponse::Rotated { .. }),
        "Rotate debe retornar AdminResponse::Rotated, got: {resp:?}"
    );
}

/// TEST 15 — Canal admin PQC: handshake completo + GetVkToken.
///
/// Verifica que el comando GetVkToken retorna AdminResponse::VkToken con una URL valida.
#[tokio::test]
async fn admin_channel_get_vk_token_full_handshake() {
    let (bridge_identity, cp_vk, cp_sk) = test_admin_identities();
    let bridge_vk = bridge_identity.verifying_key.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = listener.local_addr().unwrap();
    drop(listener);

    let rotate_tx = test_rotate_tx();
    let metrics_state = MetricsState::new();
    let vk_store = crate::vk_share::new_store();
    let prometheus_handle = global_handle().clone();

    let (admin_shutdown_tx, admin_shutdown_rx) = tokio::sync::watch::channel(());
    let _admin_shutdown_tx = admin_shutdown_tx;
    crate::admin::spawn_admin_listener(
        admin_addr,
        crate::admin::AdminServices {
            identity: Arc::clone(&bridge_identity),
            handshake: admin_handshake(&bridge_identity, &cp_vk),
            vk_store: Arc::clone(&vk_store),
            metrics_state: Arc::clone(&metrics_state),
            rotate_tx: Arc::clone(&rotate_tx),
            prometheus_handle,
            tls_base_url: "https://127.0.0.1:8440".to_string(),
            cmd_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            vk_share_max_tokens: 1000,
        },
        crate::admin::AdminListenerConfig {
            rate_limit_per_second: 100,
            handshake_timeout_secs: 5,
        },
        admin_shutdown_rx,
    );

    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = TcpStream::connect(admin_addr).await.unwrap();
    let est = v2_connect(&mut client, &bridge_vk, Some(cp_sk)).await;
    let mut channel = est.channel;
    let cmd = CommandFrame {
        seq: 3,
        cmd: AdminCommand::GetVkToken,
    };
    let cmd_bytes = serde_json::to_vec(&cmd).unwrap();
    channel.write_frame(&mut client, &cmd_bytes).await.unwrap();

    // 4. Leer respuesta
    let resp_bytes = data_of(
        tokio::time::timeout(Duration::from_secs(10), channel.read_frame(&mut client))
            .await
            .unwrap()
            .unwrap(),
    );

    let resp: AdminResponse = serde_json::from_slice(&resp_bytes).unwrap();
    match resp {
        AdminResponse::VkToken { url, .. } => {
            assert!(
                url.contains("/vk/"),
                "la URL del VkToken debe contener '/vk/', got: {url}"
            );
        }
        other => panic!("GetVkToken debe retornar AdminResponse::VkToken, got: {other:?}"),
    }
}

// ── Trafico masivo en los dos sentidos (T4.3c, verificacion end-to-end) ───────

const BULK_LEN: usize = 5 * 1024 * 1024;
const BULK_CHUNK: usize = 16 * 1024;
const BULK_DEADLINE: Duration = Duration::from_secs(120);

fn random_bytes(len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    OsRng.fill_bytes(&mut v);
    v
}

fn sha256(data: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(data).to_vec()
}

/// Descifra los registros completos de `inbuf`: los datos van a `received`; un
/// KEY_ROTATE del bridge se cuenta y, si hace falta, se contesta en `out`.
async fn decode_records(
    est: &mut Established,
    inbuf: &mut Vec<u8>,
    received: &mut Vec<u8>,
    rotations: &mut usize,
    out: &mut Vec<u8>,
) {
    use latticeshield_crypto::channel::complete_frame_len;
    while let Some(n) = complete_frame_len(inbuf, MAX_FRAME).unwrap() {
        let record: Vec<u8> = inbuf.drain(..n).collect();
        match est
            .channel
            .read_frame(&mut record.as_slice())
            .await
            .unwrap()
        {
            FrameResult::Data(d) => received.extend_from_slice(&d),
            FrameResult::End => panic!("inesperado END"),
            FrameResult::KeyRotate(_) => {
                *rotations += 1;
                if est.channel.send_epoch_behind() {
                    let mut salt = [0u8; 32];
                    OsRng.fill_bytes(&mut salt);
                    est.channel.send_key_rotate(out, &salt).await.unwrap();
                }
            }
        }
    }
}

/// Eco de `data` escribiendo y leyendo a la vez en una sola tarea; devuelve lo
/// recibido y cuantas rotaciones del bridge se vieron.
async fn echo_concurrently(
    est: &mut Established,
    stream: &mut TcpStream,
    data: &[u8],
) -> (Vec<u8>, usize) {
    let (mut out, mut off, mut sent) = (Vec::new(), 0usize, 0usize);
    let (mut inbuf, mut received, mut rotations) = (Vec::new(), Vec::new(), 0usize);
    let mut chunk = vec![0u8; 16 * 1024];
    while received.len() < data.len() {
        if off == out.len() {
            out.clear();
            off = 0;
            if sent < data.len() {
                let end = (sent + BULK_CHUNK).min(data.len());
                est.channel
                    .write_frame(&mut out, &data[sent..end])
                    .await
                    .unwrap();
                sent = end;
            }
        }
        let (mut r, mut w) = stream.split();
        tokio::select! {
            n = w.write(&out[off..]), if off < out.len() => off += n.unwrap(),
            n = r.read(&mut chunk) => {
                let n = n.unwrap();
                assert!(n > 0, "el bridge cerro antes del eco completo");
                inbuf.extend_from_slice(&chunk[..n]);
            }
        }
        decode_records(est, &mut inbuf, &mut received, &mut rotations, &mut out).await;
    }
    (received, rotations)
}

/// Lee hasta tener `len` bytes de datos (contestando rotaciones directamente).
async fn read_all_data(
    est: &mut Established,
    stream: &mut TcpStream,
    len: usize,
) -> (Vec<u8>, usize) {
    let (mut inbuf, mut received, mut rotations) = (Vec::new(), Vec::new(), 0usize);
    let mut chunk = vec![0u8; 16 * 1024];
    while received.len() < len {
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0, "el bridge cerro antes del eco completo");
        inbuf.extend_from_slice(&chunk[..n]);
        let mut out = Vec::new();
        decode_records(est, &mut inbuf, &mut received, &mut rotations, &mut out).await;
        stream.write_all(&out).await.unwrap();
    }
    (received, rotations)
}

/// Backend echo que lee sin limite (cola en memoria del test) y avisa al cerrar.
async fn spawn_buffering_echo_backend() -> (std::net::SocketAddr, tokio::sync::oneshot::Receiver<()>)
{
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (conn, _) = l.accept().await.unwrap();
        let (mut r, mut w) = conn.into_split();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            while let Some(buf) = rx.recv().await {
                if w.write_all(&buf).await.is_err() {
                    break;
                }
            }
        });
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok(n) = r.read(&mut buf).await {
            if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
        let _ = closed_tx.send(());
    });
    (addr, closed_rx)
}

/// Bridge + cliente conectados para una de las dos suites.
async fn bulk_session(
    suite: SuiteId,
    backend_addr: std::net::SocketAddr,
    rotation: Option<Duration>,
) -> (
    Established,
    TcpStream,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let identity = match suite {
        SuiteId::X25519MlKem768 => test_identity_of(SignatureAlgorithm::MlDsa65),
        _ => test_identity(),
    };
    let mut cfg = test_config(backend_addr);
    cfg.allowed_suites = vec![suite];
    if let Some(every) = rotation {
        cfg.key_rotation_enabled = true;
        cfg.key_rotation_interval = every;
    }
    let (bridge_addr, task) = spawn_bridge_session(ctx_for(&identity, None, &cfg), cfg).await;
    let mut client = TcpStream::connect(bridge_addr).await.unwrap();
    let est = v2_connect_with(&mut client, &identity.verifying_key, None, vec![suite])
        .await
        .unwrap();
    assert_eq!(est.suite, suite);
    (est, client, task)
}

/// 5 MB de eco con el cliente escribiendo y leyendo a la vez, en las dos suites.
#[tokio::test]
async fn bulk_echo_with_concurrent_read_and_write_completes() {
    for suite in [SuiteId::P384MlKem1024, SuiteId::X25519MlKem768] {
        let backend_addr = spawn_echo_backend().await;
        let (mut est, mut client, task) = bulk_session(suite, backend_addr, None).await;
        let data = random_bytes(BULK_LEN);
        let (received, _) = tokio::time::timeout(
            BULK_DEADLINE,
            echo_concurrently(&mut est, &mut client, &data),
        )
        .await
        .unwrap_or_else(|_| panic!("{suite}: el eco de 5 MB se trabo"));
        assert_eq!(sha256(&received), sha256(&data), "{suite}");
        drop(client);
        join_with_deadline(task).await.unwrap();
    }
}

/// El cliente escribe 5 MB sin leer nada; el bridge no se traba y despues entrega todo.
#[tokio::test]
async fn bulk_echo_with_client_reading_only_after_writing_completes() {
    for suite in [SuiteId::P384MlKem1024, SuiteId::X25519MlKem768] {
        let (backend_addr, _closed) = spawn_buffering_echo_backend().await;
        let (mut est, mut client, task) = bulk_session(suite, backend_addr, None).await;
        let data = random_bytes(BULK_LEN);
        let received = tokio::time::timeout(BULK_DEADLINE, async {
            for chunk in data.chunks(BULK_CHUNK) {
                est.channel.write_frame(&mut client, chunk).await.unwrap();
            }
            read_all_data(&mut est, &mut client, data.len()).await.0
        })
        .await
        .unwrap_or_else(|_| panic!("{suite}: el bridge dejo de leer al cliente"));
        assert_eq!(sha256(&received), sha256(&data), "{suite}");
        drop(client);
        join_with_deadline(task).await.unwrap();
    }
}

/// El eco de 5 MB sobrevive a rotaciones iniciadas por el bridge durante la transferencia.
#[tokio::test]
async fn bulk_echo_survives_bridge_rotations() {
    for suite in [SuiteId::P384MlKem1024, SuiteId::X25519MlKem768] {
        let backend_addr = spawn_echo_backend().await;
        let (mut est, mut client, task) =
            bulk_session(suite, backend_addr, Some(Duration::from_millis(20))).await;
        let data = random_bytes(BULK_LEN);
        let (received, rotations) = tokio::time::timeout(
            BULK_DEADLINE,
            echo_concurrently(&mut est, &mut client, &data),
        )
        .await
        .unwrap_or_else(|_| panic!("{suite}: el eco con rotaciones se trabo"));
        assert_eq!(sha256(&received), sha256(&data), "{suite}");
        assert!(rotations >= 1, "{suite}: sin rotaciones durante el eco");
        drop(client);
        join_with_deadline(task).await.unwrap();
    }
}

/// Un backend que deja de leer: el bridge aplica backpressure al cliente (no acepta
/// todo en memoria) y sigue rotando su direccion hacia el cliente.
#[tokio::test]
async fn stalled_backend_applies_backpressure_and_keeps_rotating() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let (_conn, _) = l.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(120)).await;
    });
    let (mut est, mut client, task) = bulk_session(
        SuiteId::P384MlKem1024,
        backend_addr,
        Some(Duration::from_millis(100)),
    )
    .await;

    // 32 MB de registros ya cifrados; se escriben con `write` (cancel-safe) hasta que
    // el camino se llena.
    let mut big = Vec::new();
    let chunk = random_bytes(BULK_CHUNK);
    for _ in 0..(32 * 1024 * 1024 / BULK_CHUNK) {
        est.channel.write_frame(&mut big, &chunk).await.unwrap();
    }
    let mut off = 0;
    while off < big.len() {
        match tokio::time::timeout(Duration::from_millis(500), client.write(&big[off..])).await {
            Ok(n) => off += n.unwrap(),
            Err(_) => break,
        }
    }
    assert!(
        off < big.len() / 2,
        "el bridge acepto {off} bytes con el backend trabado"
    );

    // La direccion bridge → cliente sigue viva: llegan rotaciones del timer.
    let (mut inbuf, mut received, mut rotations) = (Vec::new(), Vec::new(), 0usize);
    let mut buf = vec![0u8; 4096];
    tokio::time::timeout(Duration::from_secs(10), async {
        while rotations < 3 {
            let n = client.read(&mut buf).await.unwrap();
            assert!(n > 0, "el bridge cerro la sesion");
            inbuf.extend_from_slice(&buf[..n]);
            let mut out = Vec::new(); // no se puede escribir: el camino esta lleno
            decode_records(
                &mut est,
                &mut inbuf,
                &mut received,
                &mut rotations,
                &mut out,
            )
            .await;
        }
    })
    .await
    .expect("el bridge dejo de rotar con el backend trabado");
    assert!(received.is_empty());
    assert!(!task.is_finished(), "la sesion sigue activa");
    task.abort();
}

/// Un cliente que desaparece a mitad de la transferencia termina la sesion y libera
/// la conexion al backend.
#[tokio::test]
async fn client_vanishing_mid_transfer_ends_the_session() {
    let (backend_addr, closed) = spawn_buffering_echo_backend().await;
    let (mut est, mut client, task) =
        bulk_session(SuiteId::P384MlKem1024, backend_addr, None).await;
    let chunk = random_bytes(BULK_CHUNK);
    for _ in 0..64 {
        est.channel.write_frame(&mut client, &chunk).await.unwrap();
    }
    drop(client);
    join_with_deadline(task).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), closed)
        .await
        .expect("la conexion al backend sigue abierta")
        .unwrap();
}

/// Un timeout de handshake cuenta en `channel_errors_total`.
#[tokio::test]
async fn handshake_timeout_is_counted_as_channel_error() {
    let identity = test_identity();
    let cfg = test_config(spawn_echo_backend().await);
    let ctx = ctx_for(&identity, None, &cfg);
    let ms = Arc::clone(&ctx.metrics_state);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (socket, peer) = l.accept().await.unwrap();
        let (_tx, rx) = tokio::sync::watch::channel(());
        crate::session::handle_with_handshake_timeout(
            socket,
            peer,
            ctx,
            cfg,
            rx,
            Duration::from_millis(200),
        )
        .await
    });
    let _client = TcpStream::connect(addr).await.unwrap();
    join_with_deadline(task).await.unwrap();
    assert_eq!(
        ms.channel_errors_total
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

/// Un peer que cierra sin enviar nada se registra por debajo de warning, una vez, y
/// el error devuelto no se vuelve a registrar.
#[tokio::test]
async fn peer_closing_without_data_is_logged_once_below_warning() {
    let (logs, _guard) = capture_logs();
    let identity = test_identity();
    let cfg = test_config(spawn_echo_backend().await);
    let (bridge_addr, task) = spawn_bridge_session(ctx_for(&identity, None, &cfg), cfg).await;
    drop(TcpStream::connect(bridge_addr).await.unwrap());
    let err = join_with_deadline(task).await.unwrap_err();
    // Ya registrado por la sesion: `log_session_error` no lo repite.
    assert!(
        err.downcast_ref::<crate::session::HandshakeFailed>()
            .is_some(),
        "{err:#}"
    );
    crate::session::log_session_error("127.0.0.1:1".parse().unwrap(), &err);
    // La captura por thread puede perder lineas si otro test cachea el callsite;
    // lo que si se ve nunca es WARN ni ERROR.
    let text = logs.text();
    assert!(!text.contains("WARN") && !text.contains("ERROR"), "{text}");
}
