//! Manejo de una conexion de cliente (protocolo v2).
//!
//! Flujo por conexion:
//!   1. Handshake v2 (`transport::server_handshake`) dentro del timeout de handshake:
//!      suite negociada entre `[crypto].allowed_suites`, ServerHello firmado con la
//!      clave del servidor y, si el listener la exige, autenticacion del cliente.
//!      Si falla, el transporte ya le informo el motivo al cliente; aca se registra.
//!   2. Canal cifrado v2 devuelto por el handshake.
//!   3. Relay bidireccional entre cliente (cifrado) y backend (plaintext TCP).
//!
//! Reglas del canal (L57, L68 item 4): cualquier error de lectura o de escritura
//! cierra la sesion. Cada frame saliente (DATA o KEY_ROTATE) se cifra entero a un
//! buffer en memoria ([`Outgoing`]) y una rama del `select!` lo escribe con un solo
//! `write` que registra cuantos bytes salieron, asi que perder la carrera nunca corta
//! un frame; el numero de secuencia se consume solo para frames que salen enteros o
//! la sesion termina. El relay avanza en los dos sentidos a la vez: mientras la salida
//! hacia un peer esta bloqueada se sigue leyendo de ese peer y relayando el otro
//! sentido. Backpressure: con salida pendiente al backend no se procesan registros
//! del cliente (y con un registro completo esperando no se lee mas); con salida
//! pendiente al cliente no se lee del backend. Memoria por sentido: ~un frame maximo.
//! Cierre: cuando un lado cierra, lo pendiente para el otro se entrega dentro de
//! [`DRAIN_TIMEOUT`] y la sesion termina.
//!
//! Half-close ([`SessionContext::half_close`], the TCP listener). The relay has the same
//! shape as the native client's (`client_session::run_relay`); here the plain side is the
//! backend. Each direction ends on its own:
//!   - backend EOF: every byte read, then one END for the client ("local finished");
//!   - END from the client: every byte before it, then the write half of the backend
//!     connection is shut ("peer finished"). Any later byte is a protocol error.
//!
//! How a session ends ([`Ending`]):
//!   - clean: END sent and flushed, END received and delivered;
//!   - truncated: the tunnel ended (EOF, also inside a record, or an I/O error) before the
//!     client's END. The backend gets what was verified and then a TCP reset, never an EOF
//!     it could take for the end of the stream;
//!   - protocol error: the backend connection is reset too;
//!   - the backend failed: what it had sent still goes to the client, then the tunnel is
//!     closed without END, so the client sees a truncation;
//!   - the client left after its END: its stream was complete, ours is abandoned.
//!
//! A finished direction does not rotate and owes no rotation answer; the other one goes
//! on, rotations included.
//!
//! Las lecturas del cliente pasan por [`RecordReader`]: la rama del `select!` solo
//! hace un `read` (cancel-safe) a un buffer y el canal descifra un registro completo
//! ya en memoria, asi que una rama ganadora nunca pierde bytes de un registro.
//!
//! Rotacion de clave (por direccion, L55), si key_rotation_enabled:
//!   - Trigger por tiempo: key_rotation_interval
//!   - Trigger por bytes: max_bytes_per_key
//!   - Trigger manual: watch::Receiver de rotate_tx (admin Rotate / comando del cloud)
//!
//! El bridge rota su direccion con `send_key_rotate` (sal aleatoria de 32 bytes). Una
//! rotacion del cliente se acepta: despues de leer un KEY_ROTATE, si
//! `send_epoch_behind()` es true el bridge rota su direccion una vez.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Context;
use latticeshield_crypto::channel::{
    complete_frame_len, EncryptedChannel, FrameError, FrameResult,
};
use latticeshield_crypto::handshake_v2::ServerConfig;
use latticeshield_crypto::sig::{SigningKey, VerifyingKey};
use latticeshield_crypto::suite::{suites_for_algorithm, SuiteId};
use latticeshield_crypto::transport::{self, TransportError};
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

/// Estado compartido que se pasa a cada handler de sesion.
pub struct SessionContext {
    /// Configuracion v2 validada al arrancar ([`server_config`]).
    pub handshake: Arc<ServerConfig>,
    /// Nombre del listener en los logs de la sesion (`tcp`, `ws`); no decide nada.
    pub listener: &'static str,
    /// Whether this listener uses the END record: the end of each direction travels
    /// through the tunnel, and a tunnel that ends without the peer's END is a
    /// truncation. `false`: the first close ends the session, no END is ever sent and
    /// a received one is a protocol error.
    pub half_close: bool,
    pub metrics_state: Arc<MetricsState>,
    pub rotate_tx: Arc<watch::Sender<u64>>,
}

/// Configuracion v2 de un listener del data path (TCP y WebSocket tienen cada uno la
/// suya): clave del servidor,
/// `[crypto].allowed_suites` y, si `client` es `Some`, la clave del cliente aceptada.
/// Falla con un mensaje que nombra el setting, el archivo de clave y su algoritmo.
pub fn server_config(
    config: &ValidConfig,
    identity: &ServerIdentity,
    client: Option<&ClientVerifyingIdentity>,
) -> anyhow::Result<ServerConfig> {
    let accepted = client.map(|c| AcceptedKey {
        key: &c.verifying_key,
        path: config
            .client_vk_path
            .as_deref()
            .unwrap_or(std::path::Path::new("")),
        setting: "[auth].client_vk_path",
        keygen: "latticeshield keygen client <dir>",
    });
    build_server_config(config, identity, accepted)
}

/// Clave aceptada para la autenticacion del cliente y como nombrarla en los errores.
pub(crate) struct AcceptedKey<'a> {
    pub key: &'a VerifyingKey,
    pub path: &'a std::path::Path,
    pub setting: &'static str,
    pub keygen: &'static str,
}

fn suite_names(suites: &[SuiteId]) -> String {
    let names: Vec<String> = suites.iter().map(|s| format!("\"{s}\"")).collect();
    format!("[{}]", names.join(", "))
}

/// Valida la clave del servidor y la clave aceptada contra `[crypto].allowed_suites`
/// y construye la `ServerConfig` (compartida por el data path y el listener admin).
pub(crate) fn build_server_config(
    config: &ValidConfig,
    identity: &ServerIdentity,
    accepted: Option<AcceptedKey<'_>>,
) -> anyhow::Result<ServerConfig> {
    let suites = &config.allowed_suites;
    let sk_path = config.signing_key_path.display();
    let alg = identity.signing_key.algorithm();
    if !suites.iter().any(|s| s.params().signature == alg) {
        let mut needed: Vec<_> = suites.iter().map(|s| s.params().signature).collect();
        needed.dedup();
        let needed_names: Vec<&str> = needed.iter().map(|a| a.name()).collect();
        anyhow::bail!(
            "[crypto].allowed_suites = {} necesita una clave de servidor {}, pero {sk_path} es {alg}.\n\
             Hint: regenera la clave con `latticeshield-bridge keygen <dir> --algorithm {}` \
             o cambia [crypto].allowed_suites a {}.",
            suite_names(suites),
            needed_names.join(" o "),
            needed[0].cli_name(),
            suite_names(&suites_for_algorithm(alg)),
        );
    }
    let client_keys = match &accepted {
        None => None,
        Some(a) => {
            let client_alg = a.key.algorithm();
            if client_alg != alg {
                anyhow::bail!(
                    "{} {} es {client_alg}, pero la clave del servidor {sk_path} es {alg}: \
                     con [crypto].allowed_suites = {} la clave aceptada debe ser {alg}.\n\
                     Hint: regenera la clave con `{} --algorithm {}` \
                     o cambia la clave del servidor y [crypto].allowed_suites.",
                    a.setting,
                    a.path.display(),
                    suite_names(suites),
                    a.keygen,
                    alg.cli_name(),
                );
            }
            Some(vec![a.key.clone()])
        }
    };
    // ServerConfig se queda con la clave; el seed se copia en una clave nueva.
    let signing_key = SigningKey::from_seed(alg, identity.signing_key.seed())
        .map_err(|e| anyhow::anyhow!("{sk_path}: {e}"))?;
    ServerConfig::new(suites.clone(), signing_key, client_keys).map_err(|e| match &accepted {
        Some(a) => anyhow::anyhow!(
            "{} {}: {e} (la clave no puede usarse para autenticar clientes)",
            a.setting,
            a.path.display()
        ),
        None => anyhow::anyhow!("{sk_path}: {e}"),
    })
}

/// Lee bytes del cliente hasta tener un registro completo en memoria.
///
/// `fill` es cancel-safe (un solo `read`), asi que puede ser una rama de `select!`;
/// `next_record` solo devuelve registros completos (`channel::complete_frame_len`),
/// que `read_frame` descifra sin esperar I/O. Un encabezado invalido es un error
/// (y la sesion se cierra).
struct RecordReader {
    buf: Vec<u8>,
    max_frame_size: usize,
}

impl RecordReader {
    fn new(max_frame_size: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_frame_size,
        }
    }

    /// Hay un registro completo (o un encabezado invalido) esperando en el buffer.
    fn has_record(&self) -> bool {
        !matches!(complete_frame_len(&self.buf, self.max_frame_size), Ok(None))
    }

    fn next_record(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        let n = complete_frame_len(&self.buf, self.max_frame_size)?;
        Ok(n.map(|n| self.buf.drain(..n).collect()))
    }

    /// Un `read` del cliente al buffer; `Ok(0)` es EOF.
    async fn fill<R: AsyncRead + Unpin>(&mut self, reader: &mut R) -> std::io::Result<usize> {
        let mut chunk = [0u8; 16 * 1024];
        let n = reader.read(&mut chunk).await?;
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n)
    }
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
/// The timeout is applied ONLY around the v2 handshake (including the client's key
/// confirmation record). The relay loop runs without a session-level upper bound.
pub async fn handle_with_handshake_timeout<T>(
    mut client: T,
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

    // ── 1. Handshake v2 ──────────────────────────────────────────────────────
    let listener = ctx.listener;
    let t_handshake_start = Instant::now();
    let handshake_result = time::timeout(
        handshake_timeout,
        transport::server_handshake(
            &mut client,
            &ctx.handshake,
            &mut OsRng,
            config.max_frame_size,
        ),
    )
    .await;

    let established = match handshake_result {
        Err(_elapsed) => {
            warn!(
                %peer,
                %listener,
                "handshake timeout after {}s — closing connection",
                handshake_timeout.as_secs()
            );
            count_channel_error(&ctx.metrics_state);
            return Ok(());
        }
        Ok(Err(e)) => {
            // El transporte ya le envio al cliente el motivo (si tiene uno). Se
            // registra aca, una sola vez; el llamador no lo vuelve a registrar.
            match (&e, sent_reason(&e)) {
                (_, Some(reason)) => warn!(%peer, %reason, %listener, "handshake PQC fallido: {e}"),
                (TransportError::Io(io), None)
                    if io.kind() == std::io::ErrorKind::UnexpectedEof =>
                {
                    info!(%peer, %listener, "el peer cerro durante el handshake: {e}")
                }
                (_, None) => warn!(%peer, %listener, "handshake PQC fallido: {e}"),
            }
            count_channel_error(&ctx.metrics_state);
            return Err(HandshakeFailed(e.to_string()).into());
        }
        Ok(Ok(est)) => est,
    };

    metrics::histogram!(crate::metrics::HANDSHAKE_DURATION)
        .record(t_handshake_start.elapsed().as_secs_f64());
    match &established.peer_fingerprint {
        Some(fp) => info!(
            %peer,
            suite = %established.suite,
            client_key = %format!("SHA-384:{fp}"),
            %listener,
            "handshake PQC completado — cliente autenticado, canal cifrado activo"
        ),
        None => info!(
            %peer,
            suite = %established.suite,
            %listener,
            "handshake PQC completado — canal cifrado activo"
        ),
    }

    // ── 2. Canal cifrado ─────────────────────────────────────────────────────
    let _guard = ActiveGuard::new();
    let _ms_guard = MetricsActiveGuard::new(&ctx.metrics_state);
    let mut channel = established.channel;
    let (mut client_r, mut client_w) = tokio::io::split(client);

    // ── 3. Conexion al backend ───────────────────────────────────────────────
    let mut backend = tokio::net::TcpStream::connect(config.backend_addr)
        .await
        .context(format!("conexion a backend {}", config.backend_addr))?;
    debug!(%peer, "conectado al backend {}", config.backend_addr);

    // ── 4. Relay bidireccional con rotacion de clave ─────────────────────────
    let (mut backend_r, mut backend_w) = backend.split();

    let mut backend_buf = vec![0u8; config.max_frame_size];
    let mut records = RecordReader::new(config.max_frame_size);
    // Bytes listos para cada peer; se escriben desde una rama del `select!`.
    let mut to_client = Outgoing::default();
    let mut to_backend = Outgoing::default();
    // Un DATA del backend cabe entero; encima solo entran KEY_ROTATE de 61 bytes.
    let to_client_limit = config.max_frame_size + 4096;
    let mut bytes_this_epoch: u64 = 0;
    let mut rotate_pending = false;
    // Cliente cerro (EOF o frame vacio) / backend cerro; `stop_records` = no procesar mas.
    let (mut client_done, mut stop_records, mut backend_done) = (false, false, false);
    let mut drain_deadline: Option<time::Instant> = None;
    // Half-close only. `client_lost` / `backend_lost`: a write (or a backend read) failed,
    // so nothing more is written there; `client_shut`: our side of the tunnel is closed
    // because the backend failed; `tunnel_end`: why the tunnel ended.
    let half_close = ctx.half_close;
    let (mut client_lost, mut backend_lost, mut client_shut) = (false, false, false);
    let mut tunnel_end = String::from("conexion cerrada");

    // Watch receiver para rotacion manual (admin Rotate / comando del cloud)
    let mut rotate_rx = ctx.rotate_tx.subscribe();

    // Intervalo de tiempo para rotacion periodica.
    // El primer tick dispara inmediatamente — lo consumimos antes del loop.
    let mut key_rotation_timer = tokio::time::interval(config.key_rotation_interval);
    key_rotation_timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    key_rotation_timer.tick().await; // consume el tick inicial

    let ending = 'relay: loop {
        // ── Cliente → backend: registros completos, solo con el backend al dia ──
        while !stop_records && !to_backend.pending() && to_client.len() <= to_client_limit {
            let result = match records.next_record() {
                Ok(Some(record)) => channel.read_frame(&mut record.as_slice()).await,
                Ok(None) => break,
                Err(e) => Err(e),
            };
            let result = match result {
                Ok(FrameResult::End) if !half_close => Err(FrameError::unexpected_end()),
                result => result,
            };
            match result {
                Ok(FrameResult::Data(data)) => {
                    if data.is_empty() && !half_close {
                        debug!(%peer, "frame vacio — cerrando sesion");
                        client_done = true;
                        stop_records = true;
                        break;
                    }
                    if !backend_lost {
                        to_backend.buf = data;
                    }
                }
                Ok(FrameResult::KeyRotate(_)) => {
                    debug!(%peer, "el cliente roto su clave de envio");
                    if channel.send_epoch_behind() && !client_shut {
                        if let Err(e) =
                            rotate_into(&mut channel, &mut to_client, &ctx.metrics_state, peer)
                                .await
                        {
                            break 'relay Ending::Failed(e);
                        }
                        bytes_this_epoch = 0;
                    }
                }
                Ok(FrameResult::End) => {
                    // Everything before the END is already in the backend's socket: records
                    // are only opened with nothing pending for it.
                    debug!(%peer, "el cliente termino su sentido (END)");
                    stop_records = true;
                    if !backend_lost {
                        let _ = backend_w.shutdown().await;
                    }
                }
                Err(e) => {
                    warn!(%peer, "error leyendo frame del cliente: {e}");
                    count_channel_error(&ctx.metrics_state);
                    break 'relay Ending::Protocol;
                }
            }
        }
        if channel.recv_finished() && !records.buf.is_empty() {
            warn!(%peer, "error leyendo frame del cliente: {}", FrameError::RecvFinished);
            count_channel_error(&ctx.metrics_state);
            break 'relay Ending::Protocol;
        }

        // ── Rotacion del bridge: un KEY_ROTATE cuando la salida al cliente esta libre ──
        if rotate_pending && !to_client.pending() && !backend_done {
            if let Err(e) =
                rotate_into(&mut channel, &mut to_client, &ctx.metrics_state, peer).await
            {
                break 'relay Ending::Failed(e);
            }
            bytes_this_epoch = 0;
            rotate_pending = false;
        }

        // ── Cierre: lo pendiente para el otro lado se entrega antes de terminar ──
        let client_delivered =
            client_done && !to_backend.pending() && (stop_records || !records.has_record());
        let closing = if !half_close {
            if client_delivered || (backend_done && !to_client.pending()) {
                break 'relay Ending::Closed;
            }
            client_done || backend_done
        } else {
            let both_finished = channel.send_finished() && channel.recv_finished();
            // Nothing is written once the tunnel ended: with no byte left, our END went out
            // before, and the client closes as soon as it has it, maybe before our flush.
            let sent = !to_client.pending() || (client_done && to_client.len() == 0);
            if both_finished && sent && !backend_lost {
                break 'relay Ending::Clean;
            }
            if backend_lost && backend_done && !to_client.pending() && !client_shut {
                // The client reads what the backend sent and then the end of the tunnel.
                // Its records are still read (and dropped) until it closes: closing with
                // unread bytes would reset the connection and lose that data.
                client_shut = true;
                let _ = client_w.shutdown().await;
            }
            if backend_lost && (client_done || (client_shut && channel.recv_finished())) {
                break 'relay Ending::Closed;
            }
            if client_delivered {
                if channel.recv_finished() {
                    debug!(%peer, "el cliente cerro el tunel antes de recibir el END del backend");
                    break 'relay Ending::Closed;
                }
                break 'relay Ending::Truncated(tunnel_end);
            }
            client_done || client_lost || backend_lost || both_finished
        };
        if closing && drain_deadline.is_none() {
            drain_deadline = Some(time::Instant::now() + DRAIN_TIMEOUT);
        }

        // Cada rama es cancel-safe: un `read`, un `write` (que registra cuantos bytes
        // salieron), un `flush`, un tick o un `changed`. Los frames se cifran a memoria
        // fuera del `select!`, asi que ninguna rama perdedora corta un frame.
        let write_client = to_client.pending() && !client_lost && !(half_close && client_done);
        tokio::select! {
            // ── Salida al cliente ───────────────────────────────────────────
            result = to_client.write_to(&mut client_w), if write_client => {
                match result {
                    Ok(()) if half_close => drain_deadline = None,
                    Ok(()) => {}
                    Err(e) => {
                        debug!(%peer, "error escribiendo al cliente: {e}");
                        if !half_close {
                            break 'relay Ending::Closed;
                        }
                        // What the client sent before, its END included, may still be unread.
                        client_lost = true;
                    }
                }
            }

            // ── Salida al backend ───────────────────────────────────────────
            result = to_backend.write_to(&mut backend_w), if to_backend.pending() => {
                match result {
                    Ok(()) if half_close => drain_deadline = None,
                    Ok(()) => {}
                    Err(e) => {
                        warn!(%peer, "error escribiendo al backend: {e}");
                        if !half_close {
                            break 'relay Ending::Closed;
                        }
                        // What the backend sent before may still be unread.
                        backend_lost = true;
                        to_backend = Outgoing::default();
                    }
                }
            }

            // ── Entrada del cliente (solo si no hay un registro completo esperando) ──
            read_result = records.fill(&mut client_r), if !client_done && !records.has_record() => {
                match read_result {
                    Ok(0) => {
                        debug!(%peer, "el cliente cerro la conexion");
                        client_done = true;
                        if !records.buf.is_empty() {
                            tunnel_end = "conexion cerrada a mitad de un registro".into();
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        debug!(%peer, "error leyendo del cliente: {e}");
                        if !half_close {
                            break 'relay Ending::Closed;
                        }
                        client_done = true;
                        tunnel_end = e.to_string();
                    }
                }
            }

            // ── Backend → cliente (plaintext → frame cifrado en memoria) ────
            read_result = backend_r.read(&mut backend_buf),
                if !backend_done && !client_done && !to_client.pending() =>
            {
                match read_result {
                    Ok(0) => {
                        debug!(%peer, "backend cerro la conexion");
                        backend_done = true;
                        // After a failed write an EOF proves nothing: the error was already
                        // reported there, so the stream is not known to be complete.
                        if half_close && !backend_lost {
                            if let Err(e) = channel.seal_end(&mut to_client.buf) {
                                break 'relay Ending::Failed(
                                    anyhow::Error::new(e).context("cifrar END al cliente"),
                                );
                            }
                            to_client.needs_flush = true;
                        }
                    }
                    Ok(n) => {
                        let sealed = channel
                            .write_frame(&mut to_client.buf, &backend_buf[..n])
                            .await
                            .context("cifrar frame al cliente");
                        if let Err(e) = sealed {
                            break 'relay Ending::Failed(e);
                        }
                        to_client.needs_flush = true;
                        ctx.metrics_state.bytes_transmitted_total.fetch_add(n as u64, Ordering::Relaxed);
                        metrics::counter!(crate::metrics::BYTES_TRANSMITTED).increment(n as u64);
                        bytes_this_epoch += n as u64;
                        // Trigger por umbral de bytes
                        if config.key_rotation_enabled && bytes_this_epoch >= config.max_bytes_per_key {
                            rotate_pending = true;
                        }
                    }
                    Err(e) => {
                        warn!(%peer, "error leyendo del backend: {e}");
                        if !half_close {
                            break 'relay Ending::Closed;
                        }
                        backend_lost = true;
                        backend_done = true;
                        to_backend = Outgoing::default();
                    }
                }
            }

            // ── Rotacion periodica por intervalo de tiempo ──────────────────
            _ = key_rotation_timer.tick(), if config.key_rotation_enabled => {
                rotate_pending = true;
            }

            // ── Rotacion manual ─────────────────────────────────────────────
            // Ok = sender activo → rotar; Err = sender caido (shutdown) → no rotar.
            result = rotate_rx.changed() => {
                rotate_pending |= result.is_ok();
            }

            // ── Limite para entregar lo pendiente despues de un cierre ──────
            _ = time::sleep_until(drain_deadline.unwrap_or_else(time::Instant::now)),
                if drain_deadline.is_some() =>
            {
                debug!(%peer, "cierre: no se pudo entregar lo pendiente a tiempo");
                if !half_close || channel.recv_finished() || backend_lost {
                    break 'relay Ending::Closed;
                }
                break 'relay Ending::Truncated(tunnel_end);
            }
        }
    };

    let aborted = half_close && !matches!(ending, Ending::Clean | Ending::Closed);
    let mut result = Ok(());
    match ending {
        Ending::Clean => {
            info!(%peer, %listener, "sesion finalizada: los dos sentidos terminaron con END")
        }
        Ending::Truncated(why) => {
            count_truncated_session(&ctx.metrics_state);
            warn!(%peer, %listener, "sesion truncada: el tunel termino antes del END del cliente ({why})");
        }
        Ending::Closed | Ending::Protocol => info!(%peer, "sesion finalizada"),
        Ending::Failed(e) => result = Err(e),
    }
    if aborted {
        // Closed with a TCP reset instead of a FIN when `backend` drops.
        time::sleep(ABORT_GRACE).await;
        if let Err(e) = backend.set_zero_linger() {
            debug!(%peer, "no se pudo abortar la conexion al backend: {e}");
        }
    }
    result
}

/// Time for the kernel to deliver what was written before a connection is reset. A reset
/// discards the bytes still in flight, and macOS can lose a reset sent while there are
/// any: the backend would then wait for ever.
const ABORT_GRACE: std::time::Duration = std::time::Duration::from_millis(100);

/// How the relay of a session ended (see the module docs).
enum Ending {
    /// Both directions finished with END.
    Clean,
    /// The tunnel ended before the client's END, for this reason.
    Truncated(String),
    /// The client broke the record rules (already logged and counted).
    Protocol,
    /// A frame for the client could not be sealed.
    Failed(anyhow::Error),
    /// Any other close: a listener without half-close, a failed backend, or a client that
    /// left after its END.
    Closed,
}

/// Tiempo maximo para entregar lo pendiente a un peer despues de que el otro cerro.
const DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

fn count_truncated_session(metrics_state: &MetricsState) {
    metrics_state
        .truncated_sessions_total
        .fetch_add(1, Ordering::Relaxed);
    metrics::counter!(crate::metrics::TRUNCATED_SESSIONS).increment(1);
}

fn count_channel_error(metrics_state: &MetricsState) {
    metrics_state
        .channel_errors_total
        .fetch_add(1, Ordering::Relaxed);
    metrics::counter!(crate::metrics::CHANNEL_ERRORS).increment(1);
}

/// Bytes listos para un peer y cuantos ya salieron. `write_to` hace un solo `write`
/// (o un `flush` cuando ya salio todo), asi que es cancel-safe como rama de `select!`:
/// lo escrito queda registrado y el resto sale en la proxima vuelta. Un frame entra
/// entero al buffer antes de escribir, asi que en el cable nunca queda cortado salvo
/// que la sesion termine.
#[derive(Default)]
struct Outgoing {
    buf: Vec<u8>,
    written: usize,
    needs_flush: bool,
}

impl Outgoing {
    fn pending(&self) -> bool {
        self.written < self.buf.len() || self.needs_flush
    }

    /// Bytes que todavia no salieron.
    fn len(&self) -> usize {
        self.buf.len() - self.written
    }

    async fn write_to<W: AsyncWrite + Unpin>(&mut self, writer: &mut W) -> std::io::Result<()> {
        if self.written < self.buf.len() {
            let n = writer.write(&self.buf[self.written..]).await?;
            if n == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            self.written += n;
            self.needs_flush = true;
        } else {
            writer.flush().await?;
            self.needs_flush = false;
        }
        if self.written == self.buf.len() {
            self.buf.clear();
            self.written = 0;
        }
        Ok(())
    }
}

/// Handshake fallido, ya registrado por la sesion: los llamadores no lo registran de nuevo.
#[derive(Debug)]
pub struct HandshakeFailed(String);

impl std::fmt::Display for HandshakeFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "handshake PQC fallido: {}", self.0)
    }
}

impl std::error::Error for HandshakeFailed {}

/// Registra el error de una sesion salvo que ya se haya registrado (handshake fallido).
pub fn log_session_error(peer: SocketAddr, e: &anyhow::Error) {
    if e.downcast_ref::<HandshakeFailed>().is_none() {
        tracing::error!(%peer, "sesion error: {e:#}");
    }
}

/// Motivo que el transporte le envio al peer por un handshake fallido, si lo hubo.
pub(crate) fn sent_reason(e: &TransportError) -> Option<latticeshield_crypto::wire::ErrorReason> {
    match e {
        TransportError::Handshake(h) => h.error_reason(),
        _ => None,
    }
}

/// Rota la direccion bridge → cliente: cifra un KEY_ROTATE con una sal aleatoria de
/// 32 bytes en el buffer de salida y re-keya el envio (`send_key_rotate`). El frame
/// sale entero o la sesion termina.
async fn rotate_into(
    channel: &mut EncryptedChannel,
    out: &mut Outgoing,
    metrics_state: &Arc<MetricsState>,
    peer: SocketAddr,
) -> anyhow::Result<()> {
    let mut salt = [0u8; 32];
    OsRng.fill_bytes(&mut salt);
    channel
        .send_key_rotate(&mut out.buf, &salt)
        .await
        .context("send KEY_ROTATE frame")?;
    out.needs_flush = true;
    metrics::counter!(crate::metrics::KEY_ROTATIONS_TOTAL).increment(1);
    metrics_state
        .key_rotations_total
        .fetch_add(1, Ordering::Relaxed);
    info!(%peer, "clave de sesion rotada");
    Ok(())
}
