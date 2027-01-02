//! WebSocket integration tests — Phase 8 of latticeshield-mes22-browser-sdk
//!
//! 8.1 Full WS session: v2 handshake over WsStream<DuplexStream>, traffic both ways
//! 8.2 Origin check rejects unknown origin (on_request logic)
//! 8.3 IP rate limiting: IpCountGuard + IpCounterMap enforce per-IP limits
//! 8.4 Handshake timeout: the session ends when the client stalls mid-handshake
//! 8.5 WsStream<T> genericity confirmed by the duplex test in 8.1

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use latticeshield_bridge::{
    config::ValidConfig,
    identity::ServerIdentity,
    metrics::MetricsState,
    session::{self, SessionContext},
    ws::{IpCountGuard, IpCounterMap, OriginCheck, WsStream},
};
use latticeshield_crypto::channel::FrameResult;
use latticeshield_crypto::handshake_v2::{ClientConfig, ClientHandshake};
use latticeshield_crypto::sig::VerifyingKey;
use latticeshield_crypto::suite::DEFAULT_ALLOWED_SUITES;
use latticeshield_crypto::transport;
use rand_core::OsRng;
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::handshake::server::{Callback, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Creates an in-memory ML-DSA-87 ServerIdentity (default suite 0x0002) without
/// touching the filesystem, plus its verifying key.
fn make_server_identity() -> (Arc<ServerIdentity>, VerifyingKey) {
    let (signing_key, verifying_key) = latticeshield_crypto::sig::generate(
        latticeshield_crypto::suite::SignatureAlgorithm::MlDsa87,
        &mut OsRng,
    );
    let vk = verifying_key.clone();
    let identity = Arc::new(ServerIdentity {
        signing_key,
        verifying_key,
    });
    (identity, vk)
}

/// Session context with the v2 configuration the bridge builds at startup.
fn make_ctx(identity: &ServerIdentity, config: &ValidConfig) -> SessionContext {
    let (rotate_tx, _rotate_rx) = watch::channel(0u64);
    SessionContext {
        handshake: Arc::new(session::server_config(config, identity, None).unwrap()),
        listener: "ws",
        half_close: false,
        drain_stall_limit: session::DRAIN_STALL_LIMIT,
        metrics_state: MetricsState::new(),
        rotate_tx: Arc::new(rotate_tx),
    }
}

/// Builds a minimal ValidConfig pointing backend_addr to the given port on 127.0.0.1.
fn make_config(backend_port: u16) -> ValidConfig {
    let dummy_path = PathBuf::from("/dev/null");
    ValidConfig {
        listen_addr: "127.0.0.1:8443".parse().unwrap(),
        backend_addr: format!("127.0.0.1:{backend_port}").parse().unwrap(),
        metrics_addr: "127.0.0.1:9000".parse().unwrap(),
        max_frame_size: 65536,
        handshake_timeout_secs: 10,
        half_close_idle_timeout_secs: 600,
        max_connections_per_ip: 50,
        signing_key_path: dummy_path.clone(),
        allowed_suites: DEFAULT_ALLOWED_SUITES.to_vec(),
        log_level: "error".to_string(),
        control_plane_enabled: false,
        control_plane_endpoint: String::new(),
        control_plane_agent_name: String::new(),
        heartbeat_interval: Duration::from_secs(60),
        key_rotation_enabled: false,
        max_bytes_per_key: u64::MAX,
        key_rotation_interval: Duration::from_secs(3600),
        tls_enabled: false,
        tls_listen_addr: "127.0.0.1:8440".parse().unwrap(),
        tls_cert_path: dummy_path.clone(),
        tls_key_path: dummy_path.clone(),
        quic_enabled: false,
        quic_listen_addr: "127.0.0.1:8441".parse().unwrap(),
        quic_cert_path: dummy_path.clone(),
        quic_key_path: dummy_path.clone(),
        client_auth_enabled: false,
        client_vk_path: None,
        admin_enabled: false,
        admin_listen_addr: "127.0.0.1:8445".parse().unwrap(),
        admin_control_plane_vk_path: None,
        admin_rate_limit_per_second: 10,
        admin_handshake_timeout_secs: 5,
        control_plane_install_token: None,
        cloud_vk_path: None,
        shutdown_timeout: Duration::from_secs(5),
        ws_enabled: false,
        ws_listen_addr: "127.0.0.1:8446".parse().unwrap(),
        ws_cert_path: dummy_path.clone(),
        ws_key_path: dummy_path.clone(),
        ws_allowed_origins: vec![],
        ws_handshake_timeout_secs: 5,
        ws_max_connections_per_ip: 10,
        ws_client_auth_enabled: false,
        vk_share_max_tokens: 1000,
    }
}

/// Spawns a minimal TCP echo server that accepts one connection and echoes bytes back.
/// Returns the bound port.
async fn spawn_echo_backend() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let (mut r, mut w) = stream.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        }
    });
    port
}

/// Builds a WS pair using tokio::io::duplex — no TLS, no real TCP.
async fn make_ws_pair() -> (
    WsStream<tokio::io::DuplexStream>,
    WsStream<tokio::io::DuplexStream>,
) {
    let (client_half, server_half) = tokio::io::duplex(65536);
    let server_ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
        server_half,
        tokio_tungstenite::tungstenite::protocol::Role::Server,
        None,
    )
    .await;
    let client_ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
        client_half,
        tokio_tungstenite::tungstenite::protocol::Role::Client,
        None,
    )
    .await;
    (WsStream::new(server_ws), WsStream::new(client_ws))
}

// ── 8.1  Full WS session — v2 handshake + traffic both ways ──────────────────

/// Confirms that session::handle<T> runs the v2 session over WsStream<DuplexStream>
/// (8.1 + 8.5), the transport the WebSocket listener hands to it:
///   1. Creates a WS pair via duplex — no TLS, no real network.
///   2. Passes the server side to session::handle().
///   3. The client side runs `transport::client_handshake` (default suite 0x0002).
///   4. Several records go client → bridge → echo backend → bridge → client.
///   5. Dropping the client ends the session within the deadline.
#[tokio::test]
async fn ws_full_pqc_handshake_session_key_derived() {
    let (identity, vk) = make_server_identity();
    let backend_port = spawn_echo_backend().await;
    let config = make_config(backend_port);
    let ctx = make_ctx(&identity, &config);
    let (_shutdown_tx, shutdown_rx) = watch::channel(());

    let (server_stream, mut client_stream) = make_ws_pair().await;

    let server_handle = tokio::spawn(async move {
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        session::handle(server_stream, peer, ctx, config, shutdown_rx).await
    });

    let cfg = ClientConfig::new(DEFAULT_ALLOWED_SUITES.to_vec(), vk, None).unwrap();
    let mut est = tokio::time::timeout(
        Duration::from_secs(10),
        transport::client_handshake(&mut client_stream, &cfg, &mut OsRng, 65536),
    )
    .await
    .expect("handshake within 10 s")
    .expect("v2 handshake over WebSocket");
    assert_eq!(est.suite.wire_id(), 0x0002);

    for round in 0..3u8 {
        let payload = vec![round; 300];
        est.channel
            .write_frame(&mut client_stream, &payload)
            .await
            .unwrap();
        let mut echoed = Vec::new();
        while echoed.len() < payload.len() {
            match tokio::time::timeout(
                Duration::from_secs(10),
                est.channel.read_frame(&mut client_stream),
            )
            .await
            .expect("echo within 10 s")
            .unwrap()
            {
                FrameResult::Data(d) => echoed.extend_from_slice(&d),
                FrameResult::KeyRotate(_) => panic!("no rotation configured"),
                FrameResult::End => panic!("unexpected END"),
            }
        }
        assert_eq!(echoed, payload, "round {round}");
    }

    drop(client_stream);
    let result = tokio::time::timeout(Duration::from_secs(5), server_handle)
        .await
        .expect("session should complete within 5s")
        .expect("task shouldn't panic");
    assert!(result.is_ok(), "{result:?}");
}

// ── 8.2  Origin check rejects unknown origin ─────────────────────────────────

/// Verifies OriginCheck::on_request returns Err with 403 for non-whitelisted origins.
#[test]
fn origin_check_rejects_unknown_origin() {
    use latticeshield_bridge::ws::NormalizedOrigin;
    use tokio_tungstenite::tungstenite::handshake::server::Callback;
    use tokio_tungstenite::tungstenite::http::{HeaderValue, Request as HttpRequest};

    let check = OriginCheck {
        allowed_origins: vec![NormalizedOrigin::parse("https://allowed.example.com").unwrap()],
    };

    // Build a minimal HTTP upgrade request with a different origin.
    let mut req = HttpRequest::new(());
    req.headers_mut().insert(
        "Origin",
        HeaderValue::from_static("https://evil.example.com"),
    );
    // Wrap as tungstenite Request (which is http::Request<()>).
    let ws_request = Request::from(req);
    let ok_response = Response::new(());

    let result = check.on_request(&ws_request, ok_response);
    assert!(result.is_err(), "unknown origin should be rejected");
    assert_eq!(
        result.unwrap_err().status(),
        StatusCode::FORBIDDEN,
        "rejected origin should return 403"
    );
}

/// Verifies OriginCheck::on_request accepts a whitelisted origin.
#[test]
fn origin_check_accepts_allowed_origin() {
    use latticeshield_bridge::ws::NormalizedOrigin;
    use tokio_tungstenite::tungstenite::http::{HeaderValue, Request as HttpRequest};

    let check = OriginCheck {
        allowed_origins: vec![NormalizedOrigin::parse("https://allowed.example.com").unwrap()],
    };

    let mut req = HttpRequest::new(());
    req.headers_mut().insert(
        "Origin",
        HeaderValue::from_static("https://allowed.example.com"),
    );
    let ws_request = Request::from(req);
    let ok_response = Response::new(());

    let result = check.on_request(&ws_request, ok_response);
    assert!(result.is_ok(), "whitelisted origin should be accepted");
}

/// Verifies OriginCheck accepts any origin when allowed_origins is empty (dev mode).
#[test]
fn origin_check_empty_list_accepts_any() {
    use tokio_tungstenite::tungstenite::http::{HeaderValue, Request as HttpRequest};

    let check = OriginCheck {
        allowed_origins: Vec::new(),
    };

    let mut req = HttpRequest::new(());
    req.headers_mut().insert(
        "Origin",
        HeaderValue::from_static("https://any.example.com"),
    );
    let ws_request = Request::from(req);
    let ok_response = Response::new(());

    let result = check.on_request(&ws_request, ok_response);
    assert!(
        result.is_ok(),
        "empty allowed list should accept any origin"
    );
}

// ── 8.2b  NormalizedOrigin matching integration (H7) ─────────────────────────

/// Verifies that an allowed origin with implicit port matches an explicit default-port header (H7).
#[test]
fn origin_check_accepts_default_port_equivalent() {
    use latticeshield_bridge::ws::NormalizedOrigin;
    use tokio_tungstenite::tungstenite::handshake::server::Callback;
    use tokio_tungstenite::tungstenite::http::{HeaderValue, Request as HttpRequest};

    // Config entry without explicit port
    let check = OriginCheck {
        allowed_origins: vec![NormalizedOrigin::parse("https://app.example.com").unwrap()],
    };

    // Header has explicit :443 — must match the normalized entry
    let mut req = HttpRequest::new(());
    req.headers_mut().insert(
        "Origin",
        HeaderValue::from_static("https://app.example.com:443"),
    );
    let ws_request = Request::from(req);
    let ok_response = Response::new(());

    let result = check.on_request(&ws_request, ok_response);
    assert!(
        result.is_ok(),
        "https://app.example.com:443 must match allowed https://app.example.com (default port)"
    );
}

/// Verifies that a missing Origin header is rejected when allowed_origins is non-empty (H7).
#[test]
fn origin_check_rejects_missing_origin_header() {
    use latticeshield_bridge::ws::NormalizedOrigin;
    use tokio_tungstenite::tungstenite::handshake::server::Callback;
    use tokio_tungstenite::tungstenite::http::Request as HttpRequest;

    let check = OriginCheck {
        allowed_origins: vec![NormalizedOrigin::parse("https://app.example.com").unwrap()],
    };

    // No Origin header at all
    let req = HttpRequest::new(());
    let ws_request = Request::from(req);
    let ok_response = Response::new(());

    let result = check.on_request(&ws_request, ok_response);
    assert!(
        result.is_err(),
        "missing Origin header must be rejected when allowed_origins is non-empty"
    );
    assert_eq!(
        result.unwrap_err().status(),
        StatusCode::FORBIDDEN,
        "missing Origin must return 403"
    );
}

// ── 8.3  IP rate limiting ─────────────────────────────────────────────────────

/// Verifies that the IpCounterMap + IpCountGuard pattern correctly enforces per-IP limits.
///
/// When count >= max, new connections should be rejected.
/// When the guard is dropped, the counter is decremented (RAII).
#[test]
fn ip_rate_limit_enforced_and_released_on_drop() {
    let ip: IpAddr = "10.0.0.1".parse().unwrap();
    let map: IpCounterMap = Arc::new(Mutex::new(HashMap::new()));
    let max_per_ip: usize = 3;

    // Simulate three connections being accepted and their guards stored.
    let mut guards: Vec<IpCountGuard> = Vec::new();
    for _ in 0..max_per_ip {
        // Check-then-insert atomically via the mutex.
        let mut locked = map.lock().unwrap();
        let current = *locked.get(&ip).unwrap_or(&0);
        assert!(current < max_per_ip, "should not exceed max during setup");
        *locked.entry(ip).or_insert(0) += 1;
        drop(locked);
        guards.push(IpCountGuard {
            ip,
            map: Arc::clone(&map),
        });
    }

    // At max_per_ip connections, a new attempt is rejected.
    {
        let locked = map.lock().unwrap();
        let current = *locked.get(&ip).unwrap_or(&0);
        assert_eq!(current, max_per_ip, "counter should be at max");
        // This is the enforcement check: caller compares current >= max and rejects.
        assert!(current >= max_per_ip, "new connection should be rejected");
    }

    // Drop one guard — counter decrements.
    guards.pop(); // drop the last guard

    {
        let locked = map.lock().unwrap();
        let current = *locked.get(&ip).unwrap_or(&0);
        assert_eq!(
            current,
            max_per_ip - 1,
            "counter should decrement after drop"
        );
        // Now a new connection would be accepted.
        assert!(
            current < max_per_ip,
            "new connection should now be accepted"
        );
    }

    // Drop all remaining guards — entry removed from map.
    drop(guards);
    {
        let locked = map.lock().unwrap();
        assert!(
            locked.get(&ip).is_none(),
            "entry should be removed when counter reaches zero"
        );
    }
}

/// Verifies that multiple IPs are tracked independently.
#[test]
fn ip_rate_limit_independent_per_ip() {
    let ip1: IpAddr = "192.168.1.1".parse().unwrap();
    let ip2: IpAddr = "192.168.1.2".parse().unwrap();
    let map: IpCounterMap = Arc::new(Mutex::new(HashMap::new()));

    // Add one connection each for two different IPs.
    map.lock().unwrap().insert(ip1, 1);
    map.lock().unwrap().insert(ip2, 2);

    let _guard1 = IpCountGuard {
        ip: ip1,
        map: Arc::clone(&map),
    };

    // Dropping guard1 decrements ip1 only.
    drop(_guard1);

    let locked = map.lock().unwrap();
    assert!(
        locked.get(&ip1).is_none(),
        "ip1 entry removed after count goes to zero"
    );
    assert_eq!(
        *locked.get(&ip2).unwrap(),
        2,
        "ip2 counter should be unaffected"
    );
}

// ── 8.4  Handshake timeout ────────────────────────────────────────────────────

/// The client opens the WS connection but never sends its ClientHello: the
/// handshake timeout closes the session (Ok, as today) well before the deadline.
#[tokio::test]
async fn ws_handshake_timeout_fires_when_client_silent() {
    let (identity, _) = make_server_identity();
    let backend_port = spawn_echo_backend().await;
    let config = make_config(backend_port);
    let ctx = make_ctx(&identity, &config);
    let (_shutdown_tx, shutdown_rx) = watch::channel(());

    let (server_stream, _client_stream) = make_ws_pair().await;

    let result = tokio::time::timeout(Duration::from_secs(5), async move {
        let peer: SocketAddr = "127.0.0.1:22222".parse().unwrap();
        session::handle_with_handshake_timeout(
            server_stream,
            peer,
            ctx,
            config,
            shutdown_rx,
            Duration::from_millis(200),
        )
        .await
    })
    .await
    .expect("the handshake timeout must end the session");
    assert!(
        result.is_ok(),
        "a timeout closes the connection: {result:?}"
    );
}

/// The client sends its ClientHello, reads the ServerHello and then stalls (no key
/// confirmation): the handshake timeout still ends the session.
#[tokio::test]
async fn ws_handshake_timeout_fires_after_hello_sent() {
    let (identity, vk) = make_server_identity();
    let backend_port = spawn_echo_backend().await;
    let config = make_config(backend_port);
    let ctx = make_ctx(&identity, &config);
    let (_shutdown_tx, shutdown_rx) = watch::channel(());

    let (server_stream, mut client_stream) = make_ws_pair().await;

    let server_task = tokio::spawn(async move {
        let peer: SocketAddr = "127.0.0.1:33333".parse().unwrap();
        session::handle_with_handshake_timeout(
            server_stream,
            peer,
            ctx,
            config,
            shutdown_rx,
            Duration::from_millis(300),
        )
        .await
    });

    let cfg = ClientConfig::new(DEFAULT_ALLOWED_SUITES.to_vec(), vk, None).unwrap();
    let (_hs, m1) = ClientHandshake::start(&cfg, &mut OsRng).unwrap();
    client_stream.write_all(&m1).await.unwrap();
    client_stream.flush().await.unwrap();
    let m2 = tokio::time::timeout(
        Duration::from_secs(5),
        transport::read_handshake_frame(&mut client_stream),
    )
    .await
    .expect("ServerHello within 5 s")
    .expect("ServerHello");
    assert_eq!(m2[0], 0x02, "ServerHello frame type");
    // Do NOT send the confirmation record — leave the session hanging.

    let outcome = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("the handshake timeout must end the session")
        .expect("server task should not panic");
    assert!(
        outcome.is_ok(),
        "a timeout closes the connection: {outcome:?}"
    );
}
