//! Maneja una sesion PQC con el bridge: handshake protocol v2 + relay
//! bidireccional cifrado.
//!
//! Record layer rules (L57, L68): any read error, write error or cancelled
//! write on the channel ends the session (a fresh handshake is a new one). The
//! client never calls `rotate_key`; when a read reports `KeyRotate` it answers
//! with one `send_key_rotate` if `send_epoch_behind()`. The client does not
//! start rotations on its own.
//!
//! Cancellation: every relay `select!` branch is cancel-safe: plain `read`
//! into a buffer and plain `write` of queued bytes. Records are decrypted from
//! complete buffered bytes; frames for the bridge (`write_frame`,
//! `send_key_rotate`) are sealed into an in-memory queue, whose bytes the write
//! branch sends in order, so a frame is never cut on the wire while the session
//! lives. A sequence number is consumed only for a queued frame, which is sent
//! in full unless the session ends (and the connection with it).
//!
//! First bytes after the handshake: an error frame (0x04) whose reason is an
//! authentication failure is a rejected client key (not retried); an end of
//! stream or I/O error is a transport error (retried); any other bytes that are
//! not a valid record are a protocol error that ends the session.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rand_core::{OsRng, RngCore};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{info, warn};

use latticeshield_crypto::channel::complete_frame_len;
use latticeshield_crypto::handshake_v2::{self, ClientConfig};
use latticeshield_crypto::transport::{self, TransportError};
use latticeshield_crypto::wire::{ErrorFrame, ErrorReason, FrameHeader, MessageType, HEADER_LEN};
use latticeshield_crypto::{EncryptedChannel, FrameResult};

use crate::config::{ReconnectConfig, ValidClientConfig};
use crate::pool::ConnectionPool;

/// Bound on the whole v2 handshake (M1 to the confirmation record), the same
/// value as the bridge's default `handshake_timeout_secs`.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Size of one `read` from the bridge into the record buffer.
const READ_CHUNK: usize = 16 * 1024;

/// Bound on handing the user what is still queued once the bridge closed.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

// ── Public event type ──────────────────────────────────────────────────────────

/// Events emitted by the reconnect loop. Subscribe via `reconnect_tx`.
#[derive(Debug)]
pub enum ReconnectEvent {
    /// A reconnect attempt succeeded. `attempt` starts at 1 (first retry).
    Reconnected { attempt: u32, peer: SocketAddr },
    /// All retries exhausted or a terminal condition was hit.
    Exhausted { attempts: u32, peer: SocketAddr },
}

// ── Private types ──────────────────────────────────────────────────────────────

/// Typed handshake error. Auth and negotiation failures NEVER retry (REQ-5 / REQ-4/C).
#[derive(Debug)]
enum HandshakeError {
    Auth(anyhow::Error),
    /// No common suite or protocol version: retrying cannot help.
    Negotiation(anyhow::Error),
    Transport(anyhow::Error),
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HandshakeError::Auth(e) => write!(f, "auth: {e}"),
            HandshakeError::Negotiation(e) => write!(f, "negotiation: {e}"),
            HandshakeError::Transport(e) => write!(f, "transport: {e}"),
        }
    }
}

impl std::error::Error for HandshakeError {}

fn classify_reason(reason: ErrorReason) -> HandshakeError {
    let e = anyhow::anyhow!("bridge reported {reason:?}: {reason}");
    match reason {
        ErrorReason::AuthenticationFailed | ErrorReason::ClientAuthRequired => {
            HandshakeError::Auth(e)
        }
        ErrorReason::NoAcceptableSuite => HandshakeError::Negotiation(anyhow::anyhow!(
            "{e}; compare [client].suites on the client with [crypto].allowed_suites on the bridge"
        )),
        ErrorReason::UnsupportedVersion => HandshakeError::Negotiation(e),
        ErrorReason::MalformedMessage | ErrorReason::Unknown(_) => HandshakeError::Transport(e),
    }
}

fn classify(e: TransportError) -> HandshakeError {
    use handshake_v2::HandshakeError as H;
    match e {
        TransportError::PeerReported(reason) => classify_reason(reason),
        TransportError::Handshake(
            h @ (H::ServerAuthenticationFailed
            | H::ConfirmationFailed
            | H::ClientAuthenticationFailed
            | H::ClientAuthUnavailable),
        ) => HandshakeError::Auth(h.into()),
        TransportError::Handshake(
            h @ (H::NoAcceptableSuite | H::SuiteRejected(_) | H::UnsupportedVersion(_)),
        ) => HandshakeError::Negotiation(h.into()),
        e => HandshakeError::Transport(e.into()),
    }
}

/// Outcome of a relay cycle. Drives reconnect vs. exit decision.
enum RelayOutcome {
    /// User app closed its TCP side cleanly.
    UserEof,
    /// User app produced an I/O error (treat as terminal).
    #[allow(dead_code)]
    UserError(anyhow::Error),
    /// Bridge side dropped / errored — eligible for reconnect.
    BridgeError(anyhow::Error),
    /// The bridge rejected the session after the handshake — never retried.
    Rejected(HandshakeError),
    /// The bridge sent bytes that are neither a valid record nor an error frame.
    Protocol(anyhow::Error),
}

// ── do_handshake — sole EncryptedChannel producer ──────────────────────────────

/// Performs the protocol v2 handshake with the bridge within [`HANDSHAKE_TIMEOUT`].
///
/// Every reconnect attempt calls this fresh — new ephemeral key shares (REQ-1).
async fn do_handshake(
    mut bridge: TcpStream,
    handshake: &ClientConfig,
    config: &ValidClientConfig,
    peer: SocketAddr,
) -> Result<(EncryptedChannel, TcpStream), HandshakeError> {
    let result = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        transport::client_handshake(&mut bridge, handshake, &mut OsRng, config.max_frame_size),
    )
    .await;
    let est = match result {
        Err(_) => {
            return Err(HandshakeError::Transport(anyhow::anyhow!(
                "handshake timed out after {}s",
                HANDSHAKE_TIMEOUT.as_secs()
            )))
        }
        Ok(r) => r.map_err(classify)?,
    };
    info!(
        peer = %peer,
        suite = %est.suite,
        "handshake complete: suite {} (0x{:04x})",
        est.suite,
        est.suite.wire_id()
    );
    Ok((est.channel, bridge))
}

// ── run_relay ──────────────────────────────────────────────────────────────────

/// An error frame at the start of `pending` (only valid before the first
/// record: the bridge rejected the client authentication). `Some(Err)` when
/// the frame is complete but invalid.
fn peer_error_frame(pending: &[u8]) -> Option<Result<(usize, ErrorReason), ()>> {
    let header: [u8; HEADER_LEN] = pending.get(..HEADER_LEN)?.try_into().ok()?;
    let Ok(h) = FrameHeader::decode(header) else {
        return Some(Err(()));
    };
    let total = HEADER_LEN + h.body_len;
    let frame = pending.get(..total)?;
    Some(
        ErrorFrame::decode(frame)
            .map(|f| (total, f.reason))
            .map_err(|_| ()),
    )
}

/// Bytes queued for one peer, written with plain (cancel-safe) `write` calls.
#[derive(Default)]
struct Outbox {
    buf: Vec<u8>,
    written: usize,
}

impl Outbox {
    fn pending(&self) -> &[u8] {
        &self.buf[self.written..]
    }

    fn is_empty(&self) -> bool {
        self.written == self.buf.len()
    }

    fn advance(&mut self, n: usize) {
        self.written += n;
        if self.is_empty() {
            self.buf.clear();
            self.written = 0;
        }
    }
}

/// Bidirectional relay between user and bridge using the established encrypted channel.
///
/// Every frame for the bridge is sealed into an in-memory [`Outbox`] first
/// (sealing into a `Vec` cannot fail on I/O), and the socket writes are
/// `select!` branches that only report how many bytes went out, so a record is
/// never cut on the wire and a blocked peer never stops the other direction.
/// Backpressure: no new user data is read while bytes for the bridge are
/// pending, and no new records are decoded (nor bridge bytes read) while about
/// one maximum frame waits for the user, so memory stays bounded per direction.
#[allow(clippy::too_many_arguments)]
async fn run_relay(
    channel: &mut EncryptedChannel,
    user_r: &mut ReadHalf<TcpStream>,
    user_w: &mut WriteHalf<TcpStream>,
    bridge_r: ReadHalf<TcpStream>,
    bridge_w: WriteHalf<TcpStream>,
    user_eof: &mut bool,
    to_user: &mut Outbox,
    config: &ValidClientConfig,
    peer: SocketAddr,
) -> RelayOutcome {
    let mut bridge_r = bridge_r;
    let mut bridge_w = bridge_w;
    let mut user_buf = vec![0u8; config.max_frame_size];
    let mut read_buf = vec![0u8; READ_CHUNK];
    // Bytes read from the bridge that do not form a complete record yet.
    let mut pending: Vec<u8> = Vec::new();
    let mut to_bridge = Outbox::default();
    let mut bridge_shut = false;
    let mut got_record = false;
    let user_backlog_limit = config.max_frame_size;

    loop {
        // ── bridge → user: decode complete buffered records ───────────────────
        while to_user.pending().len() < user_backlog_limit {
            if !got_record && pending.first() == Some(&MessageType::Error.wire_id()) {
                match peer_error_frame(&pending) {
                    None => break,
                    Some(Ok((_, reason))) => {
                        return match classify_reason(reason) {
                            e @ (HandshakeError::Auth(_) | HandshakeError::Negotiation(_)) => {
                                warn!(peer = %peer, "bridge rejected the session: {e}");
                                RelayOutcome::Rejected(e)
                            }
                            e => {
                                warn!(peer = %peer, "bridge closed the session: {e}");
                                RelayOutcome::BridgeError(e.into())
                            }
                        };
                    }
                    Some(Err(())) => {
                        warn!(peer = %peer, "protocol error from bridge: invalid error frame");
                        return RelayOutcome::Protocol(anyhow::anyhow!(
                            "invalid error frame from bridge"
                        ));
                    }
                }
            }
            let n = match complete_frame_len(&pending, config.max_frame_size) {
                Ok(Some(n)) => n,
                Ok(None) => break,
                Err(e) => {
                    warn!(peer = %peer, "protocol error from bridge: {e}");
                    return RelayOutcome::Protocol(e.into());
                }
            };
            let result = channel.read_frame(&mut &pending[..n]).await;
            pending.drain(..n);
            match result {
                Ok(FrameResult::Data(data)) => {
                    got_record = true;
                    to_user.buf.extend_from_slice(&data);
                }
                Ok(FrameResult::KeyRotate(_)) => {
                    got_record = true;
                    // The receive direction is already re-keyed; answer once. Not after
                    // our write half was shut: nothing may be written to the bridge then.
                    if channel.send_epoch_behind() && !bridge_shut {
                        let mut salt = [0u8; 32];
                        OsRng.fill_bytes(&mut salt);
                        if let Err(e) = channel.send_key_rotate(&mut to_bridge.buf, &salt).await {
                            warn!(peer = %peer, "key rotation to bridge failed: {e}");
                            return RelayOutcome::BridgeError(e);
                        }
                    }
                }
                Ok(FrameResult::End) => {
                    let e = anyhow::anyhow!("invalid frame: unexpected END record");
                    warn!(peer = %peer, "protocol error from bridge: {e}");
                    return RelayOutcome::Protocol(e);
                }
                Err(e) => {
                    warn!(peer = %peer, "protocol error from bridge: {e}");
                    return RelayOutcome::Protocol(e.into());
                }
            }
        }

        // User EOF: close our sending side once everything queued went out.
        if *user_eof && to_bridge.is_empty() && !bridge_shut {
            bridge_shut = true;
            let _ = bridge_w.shutdown().await;
        }

        let read_user = !*user_eof && to_bridge.is_empty();
        let read_bridge = to_user.pending().len() < user_backlog_limit;

        // Every branch future is cancel-safe: `read` and `write` either complete
        // with a count or transfer nothing. Socket writes never happen in a body.
        tokio::select! {
            result = user_r.read(&mut user_buf), if read_user => {
                match result {
                    Ok(0) => *user_eof = true,
                    Ok(n) => {
                        if let Err(e) = channel.write_frame(&mut to_bridge.buf, &user_buf[..n]).await {
                            warn!(peer = %peer, "seal frame for bridge failed: {e}");
                            return RelayOutcome::BridgeError(e.into());
                        }
                    }
                    Err(e) => {
                        warn!(peer = %peer, "read from user failed: {e}");
                        return RelayOutcome::UserError(e.into());
                    }
                }
            }

            result = bridge_w.write(to_bridge.pending()), if !to_bridge.is_empty() => {
                match result {
                    Ok(n) if n > 0 => to_bridge.advance(n),
                    Ok(_) => {
                        warn!(peer = %peer, "write to bridge failed: wrote zero bytes");
                        return RelayOutcome::BridgeError(anyhow::anyhow!("bridge write returned zero"));
                    }
                    Err(e) => {
                        warn!(peer = %peer, "write frame to bridge failed: {e}");
                        return RelayOutcome::BridgeError(e.into());
                    }
                }
            }

            result = user_w.write(to_user.pending()), if !to_user.is_empty() => {
                match result {
                    Ok(n) if n > 0 => to_user.advance(n),
                    Ok(_) => {
                        warn!(peer = %peer, "write to user failed: wrote zero bytes");
                        return RelayOutcome::UserError(anyhow::anyhow!("user write returned zero"));
                    }
                    Err(e) => {
                        warn!(peer = %peer, "write to user failed: {e}");
                        return RelayOutcome::UserError(e.into());
                    }
                }
            }

            result = bridge_r.read(&mut read_buf), if read_bridge => {
                match result {
                    Ok(n) if n > 0 => pending.extend_from_slice(&read_buf[..n]),
                    Ok(_) if pending.is_empty() => {
                        // Clean close: hand the user what already arrived, bounded in time.
                        let flush = tokio::time::timeout(FLUSH_TIMEOUT, user_w.write_all(to_user.pending())).await;
                        if !matches!(flush, Ok(Ok(()))) {
                            warn!(peer = %peer, "flush to user failed after the bridge closed");
                            return RelayOutcome::UserError(anyhow::anyhow!("flush to user failed"));
                        }
                        if *user_eof {
                            // Bridge closed after we signaled EOF — clean close.
                            return RelayOutcome::UserEof;
                        }
                        let why = if got_record {
                            "bridge closed the connection"
                        } else {
                            "bridge closed the connection before its first record"
                        };
                        warn!(peer = %peer, "read frame from bridge failed: {why}");
                        return RelayOutcome::BridgeError(anyhow::anyhow!(why));
                    }
                    Ok(_) => {
                        warn!(peer = %peer, "read frame from bridge failed: bridge closed the connection mid-record");
                        return RelayOutcome::BridgeError(anyhow::anyhow!("bridge closed the connection mid-record"));
                    }
                    Err(e) => {
                        warn!(peer = %peer, "read frame from bridge failed: {e}");
                        return RelayOutcome::BridgeError(e.into());
                    }
                }
            }
        }
    }
}

// ── backoff ────────────────────────────────────────────────────────────────────

fn backoff(attempt: u32, cfg: &ReconnectConfig) -> Duration {
    let raw = cfg.base_delay_ms.saturating_mul(1u64 << attempt.min(20));
    let capped = raw.min(cfg.max_delay_ms);
    let jitter_span = (capped / 5).max(1);
    // ±20% jitter: random in [0, jitter_span*2]
    let jitter = OsRng.next_u32() as u64 % (jitter_span * 2 + 1);
    // capped + jitter - jitter_span can underflow if jitter_span > capped
    let ms = (capped as i64 + jitter as i64 - jitter_span as i64).max(1) as u64;
    Duration::from_millis(ms)
}

// ── handle — public entry point ────────────────────────────────────────────────

/// Maneja una conexion de usuario: realiza el handshake PQC v2 con el bridge
/// y luego relay bidireccional cifrado. Soporta reconexion transparente
/// cuando `config.reconnect.max_retries > 0`.
///
/// - `handshake`: configuracion validada al arrancar
///   (`identity::load_handshake_config`); `config.client_sk_path` indica si
///   lleva clave de cliente.
/// - `pool`: pool de conexiones TCP pre-abiertas al bridge.
/// - `reconnect_tx`: canal de eventos de reconexion (opcional).
///
/// INVARIANTE: errores de autenticacion o negociacion fallan inmediatamente sin reintentos.
pub async fn handle(
    user: TcpStream,
    peer: SocketAddr,
    config: ValidClientConfig,
    handshake: Arc<ClientConfig>,
    pool: Arc<ConnectionPool>,
    reconnect_tx: Option<Arc<mpsc::Sender<ReconnectEvent>>>,
) -> anyhow::Result<()> {
    // User-side stream is split ONCE and preserved across bridge reconnects.
    let (mut user_r, mut user_w) = tokio::io::split(user);
    let mut user_eof = false;
    let mut attempt: u32 = 0;
    let max = config.reconnect.max_retries;

    loop {
        // ── Acquire bridge connection from pool ──────────────────────────────
        let bridge = match pool.acquire().await {
            Ok(s) => s,
            Err(e) => {
                warn!(peer = %peer, bridge = %config.bridge_addr, "pool.acquire failed: {e}");
                if attempt < max {
                    tokio::time::sleep(backoff(attempt, &config.reconnect)).await;
                    attempt += 1;
                    continue;
                }
                if max > 0 {
                    if let Some(tx) = &reconnect_tx {
                        let _ = tx
                            .send(ReconnectEvent::Exhausted {
                                attempts: attempt,
                                peer,
                            })
                            .await;
                    }
                }
                let _ = user_w.shutdown().await;
                return Ok(());
            }
        };

        // ── Full PQC handshake — fresh ephemerals every time ─────────────────
        let (mut channel, bridge) = match do_handshake(bridge, &handshake, &config, peer).await {
            Ok(t) => t,
            Err(e @ (HandshakeError::Auth(_) | HandshakeError::Negotiation(_))) => {
                // Auth / negotiation failure: NEVER retry (REQ-5 / REQ-4/C).
                warn!(peer = %peer, "handshake rejected — no retry: {e}");
                let _ = user_w.shutdown().await;
                return Ok(());
            }
            Err(HandshakeError::Transport(e)) => {
                warn!(peer = %peer, "handshake transport error: {e}");
                if attempt < max {
                    tokio::time::sleep(backoff(attempt, &config.reconnect)).await;
                    attempt += 1;
                    continue;
                }
                if max > 0 {
                    if let Some(tx) = &reconnect_tx {
                        let _ = tx
                            .send(ReconnectEvent::Exhausted {
                                attempts: attempt,
                                peer,
                            })
                            .await;
                    }
                }
                let _ = user_w.shutdown().await;
                return Ok(());
            }
        };
        let (bridge_r, bridge_w) = tokio::io::split(bridge);

        // ── Emit Reconnected event on any attempt after the first ────────────
        if attempt > 0 {
            if let Some(tx) = &reconnect_tx {
                let _ = tx.send(ReconnectEvent::Reconnected { attempt, peer }).await;
            }
        }

        // ── Bidirectional relay ──────────────────────────────────────────────
        let mut to_user = Outbox::default();
        let outcome = run_relay(
            &mut channel,
            &mut user_r,
            &mut user_w,
            bridge_r,
            bridge_w,
            &mut user_eof,
            &mut to_user,
            &config,
            peer,
        )
        .await;
        if !matches!(outcome, RelayOutcome::UserEof | RelayOutcome::UserError(_)) {
            // Records already decoded still reach the user, bounded in time.
            let _ = tokio::time::timeout(FLUSH_TIMEOUT, user_w.write_all(to_user.pending())).await;
        }
        match outcome {
            RelayOutcome::UserEof | RelayOutcome::UserError(_) => {
                info!(peer = %peer, "session ended for {peer}");
                return Ok(());
            }
            RelayOutcome::Rejected(e) => {
                warn!(peer = %peer, "session rejected — no retry: {e}");
                let _ = user_w.shutdown().await;
                return Ok(());
            }
            RelayOutcome::Protocol(e) => {
                warn!(peer = %peer, "protocol error — session closed, no retry: {e}");
                let _ = user_w.shutdown().await;
                return Ok(());
            }
            RelayOutcome::BridgeError(e) => {
                if user_eof || attempt >= max {
                    if attempt >= max && max > 0 {
                        if let Some(tx) = &reconnect_tx {
                            let _ = tx
                                .send(ReconnectEvent::Exhausted {
                                    attempts: attempt,
                                    peer,
                                })
                                .await;
                        }
                    }
                    let _ = user_w.shutdown().await;
                    info!(peer = %peer, "session ended for {peer}");
                    return Ok(());
                }
                warn!(
                    peer = %peer,
                    "bridge dropped: {e} — reconnecting (attempt {})",
                    attempt + 1
                );
                tokio::time::sleep(backoff(attempt, &config.reconnect)).await;
                attempt += 1;
                // continue loop → fresh pool.acquire() + do_handshake()
            }
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    use latticeshield_crypto::handshake_v2::ServerConfig;
    use latticeshield_crypto::sig::{self, SigningKey};
    use latticeshield_crypto::suite::{SignatureAlgorithm, SuiteId};

    use crate::config::{PoolConfig, ReconnectConfig, ValidClientConfig};

    const LIMIT: Duration = Duration::from_secs(20);

    fn make_config(bridge_addr: SocketAddr) -> ValidClientConfig {
        ValidClientConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            bridge_addr,
            server_vk_path: std::path::PathBuf::from("./keys/server.vk"),
            client_sk_path: None,
            suites: vec![SuiteId::P384MlKem1024],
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

    /// Client handshake config pinned to a fresh ML-DSA-87 key, and that key's signing half.
    fn pinned() -> (Arc<ClientConfig>, SigningKey) {
        let (sk, vk) = sig::generate(SignatureAlgorithm::MlDsa87, &mut OsRng);
        let cfg = ClientConfig::new(vec![SuiteId::P384MlKem1024], vk, None).unwrap();
        (Arc::new(cfg), sk)
    }

    async fn user_pair() -> (TcpStream, TcpStream) {
        let user_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let user_addr = user_listener.local_addr().unwrap();
        let connect_task =
            tokio::spawn(async move { TcpStream::connect(user_addr).await.unwrap() });
        let (server_side, _) = user_listener.accept().await.unwrap();
        (server_side, connect_task.await.unwrap())
    }

    #[tokio::test]
    async fn bridge_connect_refused_closes_session() {
        let (hs, _sk) = pinned();

        // Bind a listener to get a valid addr, then drop it so the port is closed.
        let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bridge_addr = bridge_listener.local_addr().unwrap();
        drop(bridge_listener);

        let (user_server_side, mut user_client_side) = user_pair().await;

        let peer: SocketAddr = "127.0.0.1:19999".parse().unwrap();
        let config = make_config(bridge_addr);
        let pool = make_pool(bridge_addr);

        // handle debe retornar Ok(()) — error de sesion, no fatal.
        let result = tokio::time::timeout(
            LIMIT,
            handle(user_server_side, peer, config, hs, pool, None),
        )
        .await
        .unwrap();
        assert!(
            result.is_ok(),
            "handle should return Ok(()) on bridge refused, got: {result:?}"
        );

        // El usuario debe recibir EOF (handle hace shutdown del user write side).
        let mut buf = [0u8; 1];
        let n = user_client_side.read(&mut buf).await.unwrap();
        assert_eq!(
            n, 0,
            "user side should receive EOF after bridge connect failure"
        );
    }

    #[tokio::test]
    async fn garbage_server_hello_closes_session() {
        let (hs, _sk) = pinned();

        // Mock bridge: lee M1 y responde con ceros (no es un frame v2 valido).
        let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bridge_addr = bridge_listener.local_addr().unwrap();

        let mock = tokio::spawn(async move {
            if let Ok((mut stream, _)) = bridge_listener.accept().await {
                let _ = transport::read_handshake_frame(&mut stream).await;
                let _ = stream.write_all(&[0u8; 64]).await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });

        let (user_server_side, mut user_client_side) = user_pair().await;
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let config = make_config(bridge_addr);
        let pool = make_pool(bridge_addr);

        let result = tokio::time::timeout(
            LIMIT,
            handle(user_server_side, peer, config, hs, pool, None),
        )
        .await
        .unwrap();
        assert!(result.is_ok(), "got: {result:?}");
        let mut buf = [0u8; 1];
        assert_eq!(user_client_side.read(&mut buf).await.unwrap(), 0);
        mock.abort();
    }

    #[tokio::test]
    async fn handle_retries_on_stale_connection() {
        let (hs, _sk) = pinned();

        // El mock bridge acepta la conexion y cierra inmediatamente (simula EOF).
        let real_bridge = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let real_addr = real_bridge.local_addr().unwrap();
        let mock = tokio::spawn(async move {
            if let Ok((stream, _)) = real_bridge.accept().await {
                drop(stream);
            }
        });

        let (user_server_side, _user_client_side) = user_pair().await;
        let peer: SocketAddr = "127.0.0.1:22222".parse().unwrap();
        let config = make_config(real_addr);
        let pool = make_pool(real_addr);

        // El bridge cierra sin responder → handshake transport error → handle Ok(())
        let result = tokio::time::timeout(
            LIMIT,
            handle(user_server_side, peer, config, hs, pool, None),
        )
        .await
        .unwrap();
        assert!(
            result.is_ok(),
            "handle should return Ok(()) when bridge closes early, got: {result:?}"
        );
        mock.abort();
    }

    #[tokio::test]
    async fn test_reconnect_exhausts_max_retries() {
        let (hs, _sk) = pinned();

        // Puerto cerrado — acquire fallara.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let (user_server_side, mut user_client_side) = user_pair().await;
        let peer: SocketAddr = "127.0.0.1:33333".parse().unwrap();
        let config = make_config(closed_addr);
        let pool = make_pool(closed_addr);

        // acquire falla → Ok(()) con user recibiendo EOF.
        let result = tokio::time::timeout(
            LIMIT,
            handle(user_server_side, peer, config, hs, pool, None),
        )
        .await
        .unwrap();
        assert!(
            result.is_ok(),
            "handle should return Ok(()) after acquire fails, got: {result:?}"
        );

        let mut buf = [0u8; 1];
        let n = user_client_side.read(&mut buf).await.unwrap();
        assert_eq!(n, 0, "user side should receive EOF after acquire failure");
    }

    #[tokio::test]
    async fn test_auth_failure_does_not_retry() {
        let (hs, _pinned_sk) = pinned();
        // The bridge signs with another ML-DSA-87 key than the pinned one.
        let (other_sk, _) = sig::generate(SignatureAlgorithm::MlDsa87, &mut OsRng);
        let server =
            Arc::new(ServerConfig::new(vec![SuiteId::P384MlKem1024], other_sk, None).unwrap());

        let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bridge_addr = bridge_listener.local_addr().unwrap();

        let accept_count = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let accept_count_clone = accept_count.clone();

        let mock = tokio::spawn(async move {
            while let Ok((mut stream, _)) = bridge_listener.accept().await {
                accept_count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = transport::server_handshake(&mut stream, &server, &mut OsRng, 65536).await;
            }
        });

        let (user_server_side, _user_client_side) = user_pair().await;
        let peer: SocketAddr = "127.0.0.1:44444".parse().unwrap();
        let mut config = make_config(bridge_addr);
        config.reconnect = ReconnectConfig {
            max_retries: 3,
            base_delay_ms: 10,
            max_delay_ms: 50,
        };
        let pool = make_pool(bridge_addr);

        let result = tokio::time::timeout(
            LIMIT,
            handle(user_server_side, peer, config, hs, pool, None),
        )
        .await
        .unwrap();
        assert!(
            result.is_ok(),
            "handle should return Ok(()) on auth failure, got: {result:?}"
        );

        // Solo debe haber 1 conexion al bridge — no reintentos por auth failure.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let count = accept_count.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            count, 1,
            "bridge should only be connected once (no retry on auth failure), got: {count}"
        );
        mock.abort();
    }

    /// An END from the bridge ends the session as an unknown frame type does: what came
    /// before it reaches the user, then EOF, and there is no reconnection.
    #[tokio::test]
    async fn end_record_closes_the_session_like_an_unknown_frame_type() {
        for end in [true, false] {
            let (hs, sk) = pinned();
            let server = ServerConfig::new(vec![SuiteId::P384MlKem1024], sk, None).unwrap();
            let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let bridge_addr = bridge_listener.local_addr().unwrap();
            let mock = tokio::spawn(async move {
                let (mut stream, _) = bridge_listener.accept().await.unwrap();
                let mut channel =
                    transport::server_handshake(&mut stream, &server, &mut OsRng, 65536)
                        .await
                        .unwrap()
                        .channel;
                channel.write_frame(&mut stream, b"before").await.unwrap();
                if end {
                    channel.send_end(&mut stream).await.unwrap();
                } else {
                    stream.write_all(&[0x05]).await.unwrap();
                }
                // The bridge stays open: it is the client that closes, sending nothing.
                let mut rest = Vec::new();
                let _ = stream.read_to_end(&mut rest).await;
                assert!(rest.is_empty());
                bridge_listener
            });

            let (user_server_side, mut user_client_side) = user_pair().await;
            let mut config = make_config(bridge_addr);
            config.reconnect = ReconnectConfig {
                max_retries: 3,
                base_delay_ms: 10,
                max_delay_ms: 50,
            };
            let pool = make_pool(bridge_addr);
            let peer: SocketAddr = "127.0.0.1:55555".parse().unwrap();
            let session = handle(user_server_side, peer, config, hs, pool, None);
            let result = tokio::time::timeout(LIMIT, session).await.unwrap();
            assert!(result.is_ok(), "end={end}: {result:?}");

            let mut got = Vec::new();
            user_client_side.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"before", "end={end}");
            let listener = tokio::time::timeout(LIMIT, mock).await.unwrap().unwrap();
            let again = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
            assert!(again.is_err(), "end={end}: the client reconnected");
        }
    }
}
