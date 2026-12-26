//! Manejo de una conexion de cliente.
//!
//! Flujo por conexion:
//!   1. Handshake PQC autenticado: ServerHello firmado con ML-DSA-65 (pre-shared VK).
//!   2. Canal cifrado AES-256-GCM establecido.
//!   3. Relay bidireccional entre cliente (cifrado) y backend (plaintext TCP).
//!
//! Rotacion de clave de sesion (si key_rotation_enabled):
//!   - Trigger por tiempo: key_rotation_interval
//!   - Trigger por bytes: max_bytes_per_key
//!   - Trigger manual: watch::Receiver de rotate_tx (POST /rotate)
//!
//! On each rotation a random 32-byte nonce is generated and sent to the client in a
//! KEY_ROTATE frame; both sides then ratchet each direction key separately:
//! HKDF-SHA256(ikm = that direction's key, salt = nonce,
//! info = "latticeshield-v1-key-rotation-c2s" / "-s2c").

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Context;
use latticeshield_crypto::{
    ServerHandshake, CLIENT_RESPONSE_LEN, CLIENT_RESPONSE_SIGNED_LEN, SERVER_HELLO_SIGNED_LEN,
};
use rand_core::{OsRng, RngCore};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::watch,
    time::{self, MissedTickBehavior},
};
use tracing::{debug, info, warn};

use crate::config::ValidConfig;
use crate::identity::{ClientVerifyingIdentity, ServerIdentity};
use crate::metrics::{ActiveGuard, MetricsActiveGuard, MetricsState};
use latticeshield_crypto::channel::{ChannelRole, EncryptedChannel, FrameResult};

/// Estado compartido que se pasa a cada handler de sesion.
pub struct SessionContext {
    pub identity: Arc<ServerIdentity>,
    pub client_auth: Option<Arc<ClientVerifyingIdentity>>,
    pub metrics_state: Arc<MetricsState>,
    pub rotate_tx: Arc<watch::Sender<u64>>,
}

pub async fn handle<T>(
    client: T,
    peer: SocketAddr,
    ctx: SessionContext,
    config: ValidConfig,
    shutdown_rx: tokio::sync::watch::Receiver<()>,
) -> anyhow::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let handshake_timeout = std::time::Duration::from_secs(config.handshake_timeout_secs);
    handle_with_handshake_timeout(client, peer, ctx, config, shutdown_rx, handshake_timeout).await
}

/// Inner implementation that accepts an explicit `handshake_timeout` (SEC-H12-1).
///
/// The timeout is applied ONLY around the PQC handshake phase (write ServerHello +
/// read ClientResponse). The relay loop runs without a session-level upper bound.
pub async fn handle_with_handshake_timeout<T>(
    client: T,
    peer: SocketAddr,
    ctx: SessionContext,
    config: ValidConfig,
    _shutdown_rx: tokio::sync::watch::Receiver<()>,
    handshake_timeout: std::time::Duration,
) -> anyhow::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    info!(%peer, "conexion entrante");
    metrics::counter!(crate::metrics::CONNECTIONS_TOTAL).increment(1);
    ctx.metrics_state
        .connections_total
        .fetch_add(1, Ordering::Relaxed);

    // ── 1. Handshake PQC autenticado ────────────────────────────────────────

    // Split early so we can use the generic AsyncRead + AsyncWrite halves
    // for both the handshake phase and the relay loop below.
    let (mut client_r, mut client_w) = tokio::io::split(client);

    // Wrap ONLY the handshake (ServerHello send + ClientResponse read) in a timeout.
    // The relay loop is intentionally NOT wrapped (SEC-H12-1c).
    let t_handshake_start = Instant::now();
    let handshake_result = time::timeout(handshake_timeout, async {
        let server = ServerHandshake::new(&mut OsRng);

        // Firma el ServerHello con la clave de largo plazo — VK pre-shared en el cliente
        // Protocolo v1 hasta T4.3c: clave v1 via el adaptador temporal.
        let v1_sk = ctx.identity.v1_signing_key()?;
        let hello_bytes = server
            .server_hello_signed_bytes(&v1_sk, &mut OsRng)
            .context("firma del ServerHello")?;

        client_w
            .write_all(&hello_bytes)
            .await
            .context("envio ServerHello firmado")?;
        client_w
            .flush()
            .await
            .context("flush ServerHello firmado")?;
        debug!(%peer, "ServerHello firmado enviado ({} bytes)", SERVER_HELLO_SIGNED_LEN);

        let session_key = match &ctx.client_auth {
            Some(client_identity) => {
                let mut buf = [0u8; CLIENT_RESPONSE_SIGNED_LEN];
                client_r
                    .read_exact(&mut buf)
                    .await
                    .context("lectura ClientResponse firmado")?;
                debug!(%peer, "ClientResponse firmado recibido ({} bytes)", CLIENT_RESPONSE_SIGNED_LEN);
                server
                    .complete_from_wire_signed(&buf, &client_identity.v1_verifying_key()?)
                    .map_err(|e| {
                        warn!(%peer, "autenticacion del cliente fallida: {e}");
                        anyhow::anyhow!("client authentication failed: {e}")
                    })?
            }
            None => {
                let mut buf = [0u8; CLIENT_RESPONSE_LEN];
                client_r
                    .read_exact(&mut buf)
                    .await
                    .context("lectura ClientResponse")?;
                debug!(%peer, "ClientResponse recibido ({} bytes)", CLIENT_RESPONSE_LEN);
                server
                    .complete_from_wire(&buf)
                    .context("handshake PQC fallido")?
            }
        };

        Ok::<_, anyhow::Error>(session_key)
    })
    .await;

    let session_key = match handshake_result {
        Err(_elapsed) => {
            warn!(
                %peer,
                "handshake timeout after {}s — closing connection",
                handshake_timeout.as_secs()
            );
            return Ok(());
        }
        Ok(Err(e)) => return Err(e),
        Ok(Ok(key)) => key,
    };

    metrics::histogram!(crate::metrics::HANDSHAKE_DURATION)
        .record(t_handshake_start.elapsed().as_secs_f64());
    info!(%peer, "handshake PQC completado — canal cifrado activo");

    // ── 2. Canal cifrado ─────────────────────────────────────────────────────

    let _guard = ActiveGuard::new();
    let _ms_guard = MetricsActiveGuard::new(&ctx.metrics_state);
    let mut channel = EncryptedChannel::new(
        session_key.as_bytes(),
        ChannelRole::Server,
        config.max_frame_size,
    );

    // ── 3. Conexion al backend ───────────────────────────────────────────────

    let mut backend = tokio::net::TcpStream::connect(config.backend_addr)
        .await
        .context(format!("conexion a backend {}", config.backend_addr))?;
    debug!(%peer, "conectado al backend {}", config.backend_addr);

    // ── 4. Relay bidireccional con rotacion de clave ─────────────────────────
    let (mut backend_r, mut backend_w) = backend.split();

    let mut backend_buf = vec![0u8; config.max_frame_size];
    let mut bytes_this_epoch: u64 = 0;

    // Watch receiver para rotacion manual via POST /rotate
    let mut rotate_rx = ctx.rotate_tx.subscribe();

    // Intervalo de tiempo para rotacion periodica.
    // El primer tick dispara inmediatamente — lo consumimos antes del loop.
    let mut key_rotation_timer = tokio::time::interval(config.key_rotation_interval);
    key_rotation_timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    key_rotation_timer.tick().await; // consume el tick inicial

    loop {
        // select! retorna bool: true = hay que rotar, false = no.
        // Los tres triggers (bytes/tiempo/POST) ponen true.
        // `break` dentro de un arm es divergente (!), coerciona a bool y sale del loop.
        let should_rotate: bool = tokio::select! {
            // ── Cliente → backend (frame cifrado → plaintext) ──────────────
            frame_result = channel.read_frame(&mut client_r) => {
                match frame_result {
                    Ok(FrameResult::Data(data)) => {
                        if data.is_empty() {
                            debug!(%peer, "frame vacio — cerrando sesion");
                            break;
                        }
                        backend_w.write_all(&data).await.context("write al backend")?;
                        false
                    }
                    Ok(FrameResult::KeyRotate(_)) => {
                        // El servidor es siempre el iniciador de rotacion.
                        // Un KEY_ROTATE del cliente es inesperado — cierra sesion.
                        warn!(%peer, "KEY_ROTATE inesperado del cliente — cerrando sesion");
                        break;
                    }
                    Err(e) => {
                        warn!(%peer, "error leyendo frame del cliente: {e}");
                        ctx.metrics_state.channel_errors_total.fetch_add(1, Ordering::Relaxed);
                        metrics::counter!(crate::metrics::CHANNEL_ERRORS).increment(1);
                        break;
                    }
                }
            }

            // ── Backend → cliente (plaintext → frame cifrado) ───────────────
            read_result = backend_r.read(&mut backend_buf) => {
                match read_result {
                    Ok(0) => {
                        debug!(%peer, "backend cerro la conexion");
                        break;
                    }
                    Ok(n) => {
                        channel.write_frame(&mut client_w, &backend_buf[..n])
                            .await
                            .context("write frame al cliente")?;
                        ctx.metrics_state.bytes_transmitted_total.fetch_add(n as u64, Ordering::Relaxed);
                        metrics::counter!(crate::metrics::BYTES_TRANSMITTED).increment(n as u64);
                        bytes_this_epoch += n as u64;
                        // Trigger por umbral de bytes
                        config.key_rotation_enabled && bytes_this_epoch >= config.max_bytes_per_key
                    }
                    Err(e) => {
                        warn!(%peer, "error leyendo del backend: {e}");
                        break;
                    }
                }
            }

            // ── Rotacion periodica por intervalo de tiempo ──────────────────
            _ = key_rotation_timer.tick(), if config.key_rotation_enabled => {
                true
            }

            // ── Rotacion manual via POST /rotate ────────────────────────────
            result = rotate_rx.changed() => {
                // result.is_ok() = sender sigue activo → rotar.
                // result.is_err() = sender caido (shutdown) → no rotar.
                result.is_ok()
            }
        };

        if should_rotate {
            do_rotate(&mut channel, &mut client_w, &ctx.metrics_state, peer).await?;
            bytes_this_epoch = 0;
        }
    }

    info!(%peer, "sesion finalizada");
    Ok(())
}

/// Genera un nonce aleatorio, envia KEY_ROTATE al cliente y rota la clave local.
///
/// Each direction key is ratcheted separately with HKDF-SHA256(ikm = that direction's
/// key, salt = nonce, info = "latticeshield-v1-key-rotation-c2s" / "-s2c").
/// The previous keys are zeroized automatically by Zeroizing<T>.
async fn do_rotate(
    channel: &mut EncryptedChannel,
    writer: &mut (impl AsyncWrite + Unpin),
    metrics_state: &Arc<MetricsState>,
    peer: SocketAddr,
) -> anyhow::Result<()> {
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    channel
        .send_key_rotate(writer, &nonce)
        .await
        .context("send KEY_ROTATE frame")?;
    channel.rotate_key(&nonce);
    metrics::counter!(crate::metrics::KEY_ROTATIONS_TOTAL).increment(1);
    metrics_state
        .key_rotations_total
        .fetch_add(1, Ordering::Relaxed);
    info!(%peer, "clave de sesion rotada");
    Ok(())
}
