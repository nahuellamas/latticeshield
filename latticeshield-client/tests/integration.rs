//! Integration tests for latticeshield-client.
//!
//! These tests spin up a "mock bridge" that manually performs the server-side
//! PQC handshake using latticeshield-crypto directly (no latticeshield-bridge
//! binary crate dependency), then verify that client_session::handle completes
//! a full encrypted relay round-trip.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use latticeshield_crypto::keyfile;
use latticeshield_crypto::sig;
use latticeshield_crypto::suite::SignatureAlgorithm;
use latticeshield_crypto::{
    v1_signing_key, ChannelRole, EncryptedChannel, FrameResult, ServerHandshake,
    CLIENT_RESPONSE_LEN, CLIENT_RESPONSE_SIGNED_LEN,
};

use latticeshield_client::client_session;
use latticeshield_client::config::{PoolConfig, ReconnectConfig, ValidClientConfig};
use latticeshield_client::identity::{self, ClientIdentity};
use latticeshield_client::pool::ConnectionPool;

// ── Helpers ──────────────────────────────────────────────────────────────────

/// Spawns a trivial TCP echo backend (copies bytes back to sender).
/// Returns the bound SocketAddr.
async fn spawn_echo_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        // Accept exactly one connection and echo bidirectionally.
        if let Ok((stream, _)) = listener.accept().await {
            let (mut r, mut w) = tokio::io::split(stream);
            let _ = tokio::io::copy(&mut r, &mut w).await;
        }
    });

    addr
}

/// Builds a ValidClientConfig that points at the given bridge address.
fn make_client_config(bridge_addr: SocketAddr) -> ValidClientConfig {
    ValidClientConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        bridge_addr,
        server_vk_path: PathBuf::from("./keys/server.vk"),
        client_sk_path: None,
        max_frame_size: 65536,
        log_level: "info".to_string(),
        pool: PoolConfig::default(),
        reconnect: ReconnectConfig::default(),
    }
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

// ── Mock bridge helpers ───────────────────────────────────────────────────────

/// Performs the server-side handshake on `stream` using `sk`, then returns
/// an `EncryptedChannel` ready for data exchange. With `client_vk` the client
/// response must be signed by that key.
async fn server_handshake(
    stream: &mut TcpStream,
    sk: &latticeshield_crypto::SigningKey,
    client_vk: Option<&latticeshield_crypto::VerifyingKey>,
) -> EncryptedChannel {
    let mut rng = OsRng;

    let server_hs = ServerHandshake::new(&mut rng);

    let hello_bytes = server_hs
        .server_hello_signed_bytes(sk, &mut rng)
        .expect("server_hello_signed_bytes");
    stream
        .write_all(&hello_bytes)
        .await
        .expect("write server hello");

    let session_key = match client_vk {
        Some(client_vk) => {
            let mut buf = [0u8; CLIENT_RESPONSE_SIGNED_LEN];
            stream
                .read_exact(&mut buf)
                .await
                .expect("read signed response");
            server_hs
                .complete_from_wire_signed(&buf, client_vk)
                .expect("complete_from_wire_signed")
        }
        None => {
            let mut buf = [0u8; CLIENT_RESPONSE_LEN];
            stream
                .read_exact(&mut buf)
                .await
                .expect("read client response");
            server_hs
                .complete_from_wire(&buf)
                .expect("complete_from_wire")
        }
    };

    EncryptedChannel::new(session_key.as_bytes(), ChannelRole::Server, 65536)
}

/// Writes a v2 ML-DSA-65 server key pair to disk and loads it back the way
/// the client does at startup: the bridge side gets the v1 signing key through
/// the adapter, the client side the pinned v1 verifying key.
fn server_keys_v2() -> (
    latticeshield_crypto::SigningKey,
    Arc<latticeshield_crypto::VerifyingKey>,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().unwrap();
    let (sk, vk) = sig::generate(SignatureAlgorithm::MlDsa65, &mut OsRng);
    keyfile::save_signing_key(&dir.path().join("server.sk"), &sk).unwrap();
    keyfile::save_verifying_key(&dir.path().join("server.vk"), &vk).unwrap();
    let (pinned, _) = identity::load_v1_keys(&dir.path().join("server.vk"), None).unwrap();
    let sk = keyfile::load_signing_key(&dir.path().join("server.sk")).unwrap();
    (v1_signing_key(&sk).unwrap(), pinned, dir)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

/// Full round-trip: client connects to mock bridge, handshakes, sends data,
/// bridge relays to echo backend, data echoes back through the encrypted channel.
#[tokio::test]
async fn full_bridge_client_relay() {
    let (sk, vk, _dir) = server_keys_v2();

    let echo_addr = spawn_echo_backend().await;

    let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge_addr = bridge_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (mut client_stream, _) = bridge_listener.accept().await.unwrap();

        let mut channel = server_handshake(&mut client_stream, &sk, None).await;

        let mut backend = TcpStream::connect(echo_addr).await.unwrap();

        let (mut client_r, mut client_w) = client_stream.split();
        let (mut backend_r, mut backend_w) = backend.split();

        let plaintext = loop {
            match channel.read_frame(&mut client_r).await {
                Ok(FrameResult::Data(data)) => break data,
                Ok(FrameResult::KeyRotate(nonce)) => channel.rotate_key(&nonce),
                Err(_) => return,
            }
        };

        backend_w.write_all(&plaintext).await.unwrap();
        let _ = backend_w.shutdown().await;

        let mut echo_buf = Vec::new();
        backend_r.read_to_end(&mut echo_buf).await.unwrap();

        if !echo_buf.is_empty() {
            channel.write_frame(&mut client_w, &echo_buf).await.unwrap();
        }
    });

    let user_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let user_addr = user_listener.local_addr().unwrap();

    let user_connect = tokio::spawn(async move { TcpStream::connect(user_addr).await.unwrap() });
    let (user_server_side, _) = user_listener.accept().await.unwrap();
    let mut user_client_side = user_connect.await.unwrap();

    let peer: SocketAddr = "127.0.0.1:11111".parse().unwrap();
    let config = make_client_config(bridge_addr);
    let pool = make_pool(bridge_addr);

    let handle_task = tokio::spawn(async move {
        client_session::handle(user_server_side, peer, config, vk, None, pool, None)
            .await
            .expect("client_session::handle failed")
    });

    let payload = b"hello integration test";
    user_client_side.write_all(payload).await.unwrap();

    let mut response = vec![0u8; payload.len()];
    user_client_side.read_exact(&mut response).await.unwrap();

    assert_eq!(
        response.as_slice(),
        payload as &[u8],
        "echo response should match sent payload"
    );

    user_client_side.shutdown().await.unwrap();
    handle_task.await.unwrap();
}

/// Same as full_bridge_client_relay, but the mock bridge sends a KEY_ROTATE
/// frame mid-session. The client must handle it transparently and continue
/// decrypting subsequent DATA frames with the rotated key.
///
/// Design note: uses a single user write → guaranteed single encrypted frame.
/// Multiple writes can be coalesced by TCP into one read, making multi-frame
/// counting unreliable without application-level framing on the user side.
#[tokio::test]
async fn key_rotate_survives_relay() {
    let (sk, vk, _dir) = server_keys_v2();

    let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge_addr = bridge_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (mut client_stream, _) = bridge_listener.accept().await.unwrap();

        let mut channel = server_handshake(&mut client_stream, &sk, None).await;

        let (mut client_r, mut client_w) = client_stream.split();

        let mut rotation_nonce = [0u8; 32];
        OsRng.fill_bytes(&mut rotation_nonce);

        // Phase 1: receive ONE DATA frame (old key).
        // Using a single frame avoids TCP coalescing ambiguity — the relay
        // sends exactly one write_frame per user read(), and the user writes
        // only once before blocking on read_exact.
        let data = loop {
            match channel.read_frame(&mut client_r).await {
                Ok(FrameResult::Data(d)) => break d,
                Ok(FrameResult::KeyRotate(n)) => channel.rotate_key(&n),
                Err(_) => return,
            }
        };

        // Phase 2: KEY_ROTATE first, then echo with new key.
        // Frames are serialized in the TCP stream — relay processes
        // KeyRotate before the Data echo, fully deterministic.
        channel
            .send_key_rotate(&mut client_w, &rotation_nonce)
            .await
            .unwrap();
        channel.rotate_key(&rotation_nonce);
        channel.write_frame(&mut client_w, &data).await.unwrap();
    });

    let user_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let user_addr = user_listener.local_addr().unwrap();

    let user_connect = tokio::spawn(async move { TcpStream::connect(user_addr).await.unwrap() });
    let (user_server_side, _) = user_listener.accept().await.unwrap();
    let mut user_client_side = user_connect.await.unwrap();

    let peer: SocketAddr = "127.0.0.1:22222".parse().unwrap();
    let config = make_client_config(bridge_addr);
    let pool = make_pool(bridge_addr);

    let handle_task = tokio::spawn(async move {
        client_session::handle(user_server_side, peer, config, vk, None, pool, None)
            .await
            .expect("client_session::handle failed")
    });

    let payload = b"key-rotate-test-payload";

    user_client_side.write_all(payload).await.unwrap();

    // KEY_ROTATE is transparent to the user side — client_session handles it.
    let mut response = vec![0u8; payload.len()];
    user_client_side.read_exact(&mut response).await.unwrap();

    user_client_side.shutdown().await.unwrap();
    handle_task.await.unwrap();

    assert_eq!(
        response.as_slice(),
        payload as &[u8],
        "payload must echo back correctly after KEY_ROTATE"
    );
}

/// Mutual authentication: the v2 ML-DSA-65 client key reaches the v1
/// handshake through the adapter and the mock bridge accepts its signature.
#[tokio::test]
async fn relay_with_v2_client_authentication() {
    let (sk, vk, dir) = server_keys_v2();
    ClientIdentity::generate_and_save(dir.path(), SignatureAlgorithm::MlDsa65).unwrap();
    let (_, client) = identity::load_v1_keys(
        &dir.path().join("server.vk"),
        Some(&dir.path().join("client.sk")),
    )
    .unwrap();
    let client = client.expect("client identity");
    let client_vk = latticeshield_crypto::v1_verifying_key(&client.verifying_key).unwrap();

    let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge_addr = bridge_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut client_stream, _) = bridge_listener.accept().await.unwrap();
        let mut channel = server_handshake(&mut client_stream, &sk, Some(&client_vk)).await;
        let (mut r, mut w) = client_stream.split();
        if let Ok(FrameResult::Data(d)) = channel.read_frame(&mut r).await {
            channel.write_frame(&mut w, &d).await.unwrap();
        }
    });

    let user_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let user_addr = user_listener.local_addr().unwrap();
    let user_connect = tokio::spawn(async move { TcpStream::connect(user_addr).await.unwrap() });
    let (user_server_side, _) = user_listener.accept().await.unwrap();
    let mut user = user_connect.await.unwrap();

    let peer: SocketAddr = "127.0.0.1:33333".parse().unwrap();
    let config = make_client_config(bridge_addr);
    let pool = make_pool(bridge_addr);
    let handle_task = tokio::spawn(async move {
        client_session::handle(user_server_side, peer, config, vk, Some(client), pool, None)
            .await
            .expect("client_session::handle failed")
    });

    user.write_all(b"mutual-auth").await.unwrap();
    let mut response = [0u8; 11];
    user.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"mutual-auth");
    user.shutdown().await.unwrap();
    handle_task.await.unwrap();
}

/// Startup with an ML-DSA-87 pinned key or client key fails with the
/// adapter's protocol v1 message, and no connection reaches the bridge.
#[tokio::test]
async fn ml_dsa_87_keys_fail_before_connecting() {
    let dir = tempfile::tempdir().unwrap();
    let (_, vk87) = sig::generate(SignatureAlgorithm::MlDsa87, &mut OsRng);
    let (_, vk65) = sig::generate(SignatureAlgorithm::MlDsa65, &mut OsRng);
    let vk87_path = dir.path().join("server87.vk");
    let vk65_path = dir.path().join("server.vk");
    keyfile::save_verifying_key(&vk87_path, &vk87).unwrap();
    keyfile::save_verifying_key(&vk65_path, &vk65).unwrap();
    let client_dir = dir.path().join("c87");
    ClientIdentity::generate_and_save(&client_dir, SignatureAlgorithm::MlDsa87).unwrap();

    let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let msg = latticeshield_crypto::V1KeyError::NeedsMlDsa65.to_string();

    let err = identity::load_v1_keys(&vk87_path, None).err().unwrap();
    assert!(format!("{err:#}").contains(&msg), "{err:#}");
    let err = identity::load_v1_keys(&vk65_path, Some(&client_dir.join("client.sk")))
        .err()
        .unwrap();
    assert!(format!("{err:#}").contains(&msg), "{err:#}");

    let accepted = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        bridge_listener.accept(),
    )
    .await;
    assert!(accepted.is_err(), "no connection may reach the bridge");
}
