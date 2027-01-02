//! TCP listener — acepta conexiones y despacha una tarea por sesion.
//! Tambien inicia el servidor HTTP de metricas Prometheus en un puerto dedicado.
//!
//! El endpoint POST /rotate envia una senal de rotacion a todas las sesiones activas
//! via un tokio::sync::watch::Sender<u64>. Cada sesion subscribe al mismo canal.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    extract::State,
    http::header::{
        CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS,
        X_FRAME_OPTIONS,
    },
    response::IntoResponse,
    routing::get,
};
use latticeshield_crypto::sig::VerifyingKey;
use metrics_exporter_prometheus::PrometheusHandle;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{error, info, warn};

use crate::{
    config::ValidConfig,
    control_plane,
    control_plane::BridgeCommand,
    http_relay::HttpRelay,
    identity::{ClientVerifyingIdentity, ServerIdentity},
    metrics,
    metrics::MetricsState,
    quic, session, tls, vk_share, ws,
};

/// Estado compartido del servidor HTTP de metricas.
/// Se pasa a los handlers axum via State extractor.
#[derive(Clone)]
pub(crate) struct MetricsAppState {
    pub prometheus_handle: PrometheusHandle,
}

pub async fn run(config: ValidConfig) -> anyhow::Result<()> {
    // Toda verificacion de claves y configuracion que puede detener el bridge
    // corre aca, antes de iniciar cualquier listener o tarea en segundo plano.
    // ── Cargar identidad del servidor (falla rapido si no existe o permisos incorrectos)
    let identity = Arc::new(ServerIdentity::load(&config.signing_key_path).map_err(|e| {
        anyhow::anyhow!(
            "no se pudo cargar el keypair del servidor: {e}\n\
                 Hint: ejecuta `latticeshield-bridge keygen ./keys` para generar las claves."
        )
    })?);
    info!(path = %config.signing_key_path.display(), "identidad del servidor cargada");

    // ── Cargar VK del cliente para autenticacion mutua (opcional) ───────────
    let client_vk: Option<ClientVerifyingIdentity> = if config.client_auth_enabled
        || config.ws_client_auth_enabled
    {
        let path = config
            .client_vk_path
            .as_ref()
            .expect("client_auth_enabled o ws_client_auth_enabled => client_vk_path is Some");
        // El error de keyfile ya empieza con la ruta.
        let vk = ClientVerifyingIdentity::load(path)
            .map_err(|e| anyhow::anyhow!(
                "no se pudo cargar la VK del cliente desde {e:#}\n\
                 Hint: distribuye la VK del cliente en la ruta configurada en [auth].client_vk_path."
            ))?;
        info!(path = %path.display(), "autenticacion mutua habilitada — VK del cliente cargada");
        Some(vk)
    } else {
        None
    };

    // ── VK del cloud: solo con el control plane habilitado (Config::validate()
    // exige la ruta). Sin ella no hay tarea de control plane: ningun comando del
    // cloud se ejecuta sin una firma verificada con esta clave.
    let cloud_vk: Option<Arc<VerifyingKey>> = if config.control_plane_enabled {
        let path = config.cloud_vk_path.as_ref().expect(
            "control_plane_enabled => cloud_vk_path is Some — validado en Config::validate()",
        );
        // El error de keyfile ya empieza con la ruta.
        let vk = control_plane::load_cloud_vk(path).map_err(|e| {
            anyhow::anyhow!(
                "no se pudo cargar la VK del cloud desde {e:#}\n\
                 Hint: copia la VK v2 del cloud en la ruta configurada en [control_plane].cloud_vk_path."
            )
        })?;
        info!(path = %path.display(), "VK del cloud cargada — los comandos del cloud se verifican por firma");
        Some(Arc::new(vk))
    } else {
        None
    };

    // ── VK del control plane para el listener admin (opcional) ──────────────
    let admin_cp_vk = if config.admin_enabled {
        let path = config.admin_control_plane_vk_path.as_ref().expect(
            "admin_enabled => admin_control_plane_vk_path is Some — validado en Config::validate()",
        );
        // El error de keyfile ya empieza con la ruta.
        let cp_vk = crate::identity::ControlPlaneVerifyingIdentity::load(path).map_err(|e| {
            anyhow::anyhow!(
                "no se pudo cargar la VK del control plane desde {e:#}\n\
                 Hint: ejecuta `latticeshield-bridge admin-keygen ./keys` para generar las claves."
            )
        })?;
        Some(cp_vk)
    } else {
        None
    };

    // ── Configuraciones del handshake v2 (validadas antes de cualquier listener) ──
    // Cada listener recibe la suya, armada con su propia regla de autenticacion.
    let tcp_handshake = Arc::new(session::server_config(
        &config,
        &identity,
        client_vk.as_ref().filter(|_| config.client_auth_enabled),
    )?);
    let ws_handshake = if config.ws_enabled {
        Some(Arc::new(session::server_config(
            &config,
            &identity,
            client_vk.as_ref().filter(|_| config.ws_client_auth_enabled),
        )?))
    } else {
        None
    };
    let admin_handshake = match &admin_cp_vk {
        Some(cp_vk) => Some(Arc::new(crate::admin::server_config(
            &config, &identity, cp_vk,
        )?)),
        None => None,
    };
    info!(
        allowed_suites = ?config.allowed_suites.iter().map(|s| s.config_name()).collect::<Vec<_>>(),
        algorithm = %identity.signing_key.algorithm(),
        "handshake v2 configurado"
    );

    // ── Acceptor TLS (opcional) ─────────────────────────────────────────────
    let tls_acceptor = if config.tls_enabled {
        let acceptor =
            tls::build_acceptor(&config.tls_cert_path, &config.tls_key_path).map_err(|e| {
                anyhow::anyhow!(
                "TLS setup failed: {e}\n\
                 Hint: use `latticeshield-bridge tls-keygen ./keys` to generate a self-signed cert."
            )
            })?;
        Some(Arc::new(acceptor))
    } else {
        None
    };

    let metrics_handle = metrics::init()?;
    let metrics_state = MetricsState::new();

    // ── Canal de rotacion de claves — broadcast a todas las sesiones ─────────
    let (rotate_tx, _rotate_rx_init) = watch::channel(0u64);
    let rotate_tx = Arc::new(rotate_tx);

    // ── 5.1: Graceful shutdown channel + signal handler ─────────────────────
    // _shutdown_tx is held alive until end of run() — dropping it would close the channel.
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
    let _shutdown_tx = shutdown_tx;
    {
        let shutdown_tx_signal = _shutdown_tx.clone();
        tokio::spawn(async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{signal, SignalKind};
                let ctrl_c = tokio::signal::ctrl_c();
                let mut sigterm =
                    signal(SignalKind::terminate()).expect("failed to register SIGTERM handler");
                tokio::select! {
                    _ = ctrl_c => info!("shutdown: SIGINT received"),
                    _ = sigterm.recv() => info!("shutdown: SIGTERM received"),
                }
            }
            #[cfg(not(unix))]
            {
                tokio::signal::ctrl_c().await.ok();
                info!("shutdown: SIGINT received");
            }
            let _ = shutdown_tx_signal.send(());
        });
    }

    // ── VkShareStore — initialised once at startup, shared across handlers ───
    let vk_store = vk_share::new_store();

    // ── Metrics HTTP server (puerto dedicado, plain HTTP) ───────────────────
    let tls_base_url = format!("https://{}", config.tls_listen_addr);
    let app_state = MetricsAppState {
        prometheus_handle: metrics_handle.clone(),
    };
    // 5.3: metrics server with graceful shutdown
    let metrics_handle_task =
        spawn_metrics_server(config.metrics_addr, app_state, shutdown_rx.clone());

    // ── QUIC listener (optional — only when quic.enabled = true) ────────────
    let quic_handle = if config.quic_enabled {
        Some(spawn_quic_listener(config.clone(), shutdown_rx.clone()))
    } else {
        None
    };

    // ── TLS listener (optional — only when tls.enabled = true) ──────────────
    let tls_handle = tls_acceptor.map(|acceptor| {
        spawn_tls_listener(
            config.clone(),
            acceptor,
            Arc::clone(&vk_store),
            shutdown_rx.clone(),
        )
    });

    // ── Admin PQC listener (:8445 — optional) ───────────────────────────────
    let admin_handle = if let Some(admin_handshake) = admin_handshake {
        let handle = crate::admin::spawn_admin_listener(
            config.admin_listen_addr,
            crate::admin::AdminServices {
                identity: Arc::clone(&identity),
                handshake: admin_handshake,
                vk_store: Arc::clone(&vk_store),
                metrics_state: Arc::clone(&metrics_state),
                rotate_tx: Arc::clone(&rotate_tx),
                prometheus_handle: metrics_handle.clone(),
                tls_base_url: tls_base_url.clone(),
                cmd_seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                vk_share_max_tokens: config.vk_share_max_tokens,
            },
            crate::admin::AdminListenerConfig {
                rate_limit_per_second: config.admin_rate_limit_per_second,
                handshake_timeout_secs: config.admin_handshake_timeout_secs,
            },
            shutdown_rx.clone(),
        );
        info!(addr = %config.admin_listen_addr, "admin PQC listener iniciado");
        Some(handle)
    } else {
        None
    };

    // ── WebSocket listener (optional — only when websocket.enabled = true) ──
    let ws_handle = ws_handshake.map(|ws_handshake| {
        spawn_ws_listener(
            config.clone(),
            ws_handshake,
            Arc::clone(&metrics_state),
            Arc::clone(&rotate_tx),
            shutdown_rx.clone(),
        )
    });

    // ── TCP proxy listener ───────────────────────────────────────────────────
    let listener = TcpListener::bind(config.listen_addr).await?;
    info!(addr = %config.listen_addr, "LatticeShield escuchando");
    info!(backend = %config.backend_addr, "backend configurado");
    info!(
        timeout_secs = config.handshake_timeout_secs,
        max_per_ip = config.max_connections_per_ip,
        "PQC TCP listener limits"
    );

    // ── Control plane heartbeat task (non-blocking, optional) ────────────────
    let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel::<BridgeCommand>(32);
    {
        let rotate_tx = Arc::clone(&rotate_tx);
        let metrics_state = Arc::clone(&metrics_state);
        tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    BridgeCommand::Rotate => {
                        rotate_tx.send_modify(|c| *c += 1);
                        let active = metrics_state
                            .connections_active
                            .load(std::sync::atomic::Ordering::Relaxed);
                        metrics_state
                            .key_rotations_total
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        tracing::info!(
                            active_sessions = active,
                            "BridgeCommand::Rotate executed — key rotation triggered"
                        );
                    }
                    BridgeCommand::Unknown => {
                        tracing::warn!("unknown BridgeCommand received, skipping");
                    }
                }
            }
        });
    }
    let cp_handle = cloud_vk.map(|cloud_vk| {
        let cfg = config.clone();
        let ms = Arc::clone(&metrics_state);
        let id = Arc::clone(&identity);
        let cp_shutdown_rx = shutdown_rx.clone();
        tokio::spawn(async move {
            control_plane::start(cfg, ms, id, cloud_vk, cmd_tx, cp_shutdown_rx).await;
        })
    });

    // ── 5.4: Main PQC accept loop with shutdown select ──────────────────────
    let tcp_ip_counter: ws::IpCounterMap =
        Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    let tcp_max_per_ip = config.max_connections_per_ip as usize;
    let mut session_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let mut shutdown_rx_pqc = shutdown_rx.clone();
    loop {
        tokio::select! {
            accept_result = listener.accept() => {
                let (socket, peer) = match accept_result {
                    Ok(pair) => pair,
                    Err(e) => {
                        error!("PQC accept error: {e}");
                        continue;
                    }
                };

                // ── Per-IP connection cap (SEC-OBS3-2) ────────────────────
                let peer_ip = peer.ip();
                {
                    let mut map = tcp_ip_counter.lock().unwrap_or_else(|e| e.into_inner());
                    let count = map.entry(peer_ip).or_insert(0);
                    if *count >= tcp_max_per_ip {
                        warn!(%peer, "PQC: connection rejected — IP rate limit ({tcp_max_per_ip}) exceeded");
                        drop(socket);
                        continue;
                    }
                    *count += 1;
                }
                let ip_counter_for_task = Arc::clone(&tcp_ip_counter);

                let ctx = session::SessionContext {
                    handshake: Arc::clone(&tcp_handshake),
                    listener: "tcp",
                    half_close: true,
                    drain_stall_limit: session::DRAIN_STALL_LIMIT,
                    metrics_state: Arc::clone(&metrics_state),
                    rotate_tx: Arc::clone(&rotate_tx),
                };
                let cfg = config.clone();
                let session_shutdown_rx = shutdown_rx.clone();

                let handle = tokio::spawn(async move {
                    let _ip_guard = ws::IpCountGuard {
                        ip: peer_ip,
                        map: ip_counter_for_task,
                    };
                    if let Err(e) = session::handle(socket, peer, ctx, cfg, session_shutdown_rx).await {
                        session::log_session_error(peer, &e);
                    }
                });
                session_handles.push(handle);
            }
            _ = shutdown_rx_pqc.changed() => {
                info!("shutdown: PQC listener stopping");
                break;
            }
        }
    }

    // ── Drain phase — wait for in-flight sessions ────────────────────────────
    info!(
        "shutdown: draining {} in-flight sessions",
        session_handles.len()
    );
    for handle in session_handles {
        if tokio::time::timeout(config.shutdown_timeout, handle)
            .await
            .is_err()
        {
            warn!("shutdown: session drain timeout exceeded, forcing exit");
        }
    }

    // Wait for listener tasks to finish
    if let Some(h) = tls_handle {
        if tokio::time::timeout(config.shutdown_timeout, h)
            .await
            .is_err()
        {
            warn!("shutdown: TLS listener drain timeout exceeded, forcing exit");
        }
    }
    if let Some(h) = quic_handle {
        if tokio::time::timeout(config.shutdown_timeout, h)
            .await
            .is_err()
        {
            warn!("shutdown: QUIC listener drain timeout exceeded, forcing exit");
        }
    }
    if let Some(h) = admin_handle {
        if tokio::time::timeout(config.shutdown_timeout, h)
            .await
            .is_err()
        {
            warn!("shutdown: admin listener drain timeout exceeded, forcing exit");
        }
    }
    if let Some(h) = ws_handle {
        if tokio::time::timeout(config.shutdown_timeout, h)
            .await
            .is_err()
        {
            warn!("shutdown: WS listener drain timeout exceeded, forcing exit");
        }
    }
    if let Some(h) = cp_handle {
        if tokio::time::timeout(config.shutdown_timeout, h)
            .await
            .is_err()
        {
            warn!("shutdown: control_plane drain timeout exceeded, forcing exit");
        }
    }
    if tokio::time::timeout(config.shutdown_timeout, metrics_handle_task)
        .await
        .is_err()
    {
        warn!("shutdown: metrics server drain timeout exceeded, forcing exit");
    }

    info!("shutdown: complete");
    Ok(())
}

pub(crate) fn metrics_app(state: MetricsAppState) -> axum::Router {
    axum::Router::new()
        .route("/metrics", get(metrics_handler))
        .route("/healthz", get(healthz_handler))
        .with_state(state)
}

/// Maximum HTTP head size for the TLS routing pre-read (8 KiB — matches nginx default).
const MAX_HEAD_BYTES: usize = 8 * 1024;

/// Result of reading the HTTP head from a TLS stream.
enum HeadResult {
    /// Full head found (ended with `\r\n\r\n`). Contains all bytes read so far.
    Complete(Vec<u8>),
    /// Buffer exceeded 8 KiB without finding end-of-headers — respond 400.
    TooLarge,
    /// Client closed the connection before sending a complete head.
    Eof,
}

/// Read bytes from `stream` into `buf` until `\r\n\r\n` is found.
///
/// Returns:
/// - `HeadResult::Complete(buf)` when the full head is in the buffer.
/// - `HeadResult::TooLarge` when `buf.len() >= MAX_HEAD_BYTES` before `\r\n\r\n`.
/// - `HeadResult::Eof` when the connection closes before the head is complete.
async fn read_http_head_inplace(
    stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    buf: &mut Vec<u8>,
) -> HeadResult {
    loop {
        // Check limit before reading more — prevent unbounded memory growth
        if buf.len() >= MAX_HEAD_BYTES {
            return HeadResult::TooLarge;
        }

        let mut chunk = [0u8; 4096];
        let n = match stream.read(&mut chunk).await {
            Ok(n) => n,
            Err(_) => return HeadResult::Eof,
        };
        if n == 0 {
            return HeadResult::Eof;
        }
        buf.extend_from_slice(&chunk[..n]);

        // Check again after reading (the chunk might have pushed us over the limit)
        if buf.len() >= MAX_HEAD_BYTES {
            // We have enough bytes — check if the head is complete before rejecting
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                return HeadResult::Complete(buf.clone());
            }
            return HeadResult::TooLarge;
        }

        // Check if we have the end-of-headers marker
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return HeadResult::Complete(buf.clone());
        }
    }
}

/// Extract the token from a `GET /vk/:token` request line.
///
/// Returns `Some(token)` only when:
/// - The HTTP method is exactly `GET` (any other method returns `None` — passed through to relay)
/// - The request path starts with `/vk/`
///
/// Strict GET-only enforcement is intentional: a `POST /vk/...` that belongs to
/// the backend would otherwise be silently hijacked by the bridge.
fn extract_vk_token(buf: &[u8]) -> Option<String> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    if req.parse(buf).ok()?.is_complete() {
        let method = req.method?;
        let path = req.path?;
        if method == "GET" {
            path.strip_prefix("/vk/").map(|t| t.to_string())
        } else {
            None
        }
    } else {
        None
    }
}

fn spawn_tls_listener(
    config: ValidConfig,
    acceptor: Arc<tokio_rustls::TlsAcceptor>,
    vk_store: vk_share::VkShareStore,
    mut shutdown_rx: tokio::sync::watch::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let listener = match TcpListener::bind(config.tls_listen_addr).await {
            Ok(l) => l,
            Err(e) => {
                error!(addr = %config.tls_listen_addr, "TLS listener bind failed: {e}");
                return;
            }
        };
        info!(addr = %config.tls_listen_addr, "TLS (HTTPS) listener active");

        loop {
            let (socket, peer) = tokio::select! {
                accept_result = listener.accept() => {
                    match accept_result {
                        Ok(pair) => pair,
                        Err(e) => {
                            tracing::warn!("TLS accept error: {e}");
                            continue;
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    info!("shutdown: TLS listener stopping");
                    break;
                }
            };

            let acceptor = Arc::clone(&acceptor);
            let relay = HttpRelay::new(config.backend_addr);
            let vk_store = Arc::clone(&vk_store);

            tokio::spawn(async move {
                match acceptor.accept(socket).await {
                    Ok(mut tls_stream) => {
                        // ── Phase 5: Read HTTP head for routing ──────────────
                        let mut buf = Vec::with_capacity(4096);
                        match read_http_head_inplace(&mut tls_stream, &mut buf).await {
                            HeadResult::TooLarge => {
                                // Head exceeded 8 KiB — respond 400 and close
                                tracing::warn!(%peer, "TLS: HTTP head exceeded 8 KiB — 400");
                                let resp = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                                let (_, mut w) = tokio::io::split(tls_stream);
                                let _ = w.write_all(resp).await;
                            }
                            HeadResult::Eof => {
                                // Client closed connection — nothing to do
                                tracing::debug!(%peer, "TLS: client EOF before head complete");
                            }
                            HeadResult::Complete(head_bytes) => {
                                if let Some(token) = extract_vk_token(&head_bytes) {
                                    // ── GET /vk/:token — handle locally ─────
                                    let response = vk_share::vk_response(&token, &vk_store, peer);
                                    let (_, mut w) = tokio::io::split(tls_stream);
                                    let _ = w.write_all(&response).await;
                                } else {
                                    // ── All other paths — relay to backend ──
                                    if let Err(e) = relay
                                        .handle_with_preread(tls_stream, peer, head_bytes)
                                        .await
                                    {
                                        tracing::warn!(%peer, "TLS relay error: {e:#}");
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(%peer, "TLS handshake failed: {e}");
                    }
                }
            });
        }
    })
}

fn spawn_quic_listener(
    config: ValidConfig,
    mut shutdown_rx: tokio::sync::watch::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let endpoint = match quic::build_endpoint(
            &config.quic_cert_path,
            &config.quic_key_path,
            config.quic_listen_addr,
        ) {
            Ok(e) => e,
            Err(e) => {
                error!(addr = %config.quic_listen_addr, "QUIC endpoint build failed: {e}");
                return;
            }
        };
        info!(addr = %config.quic_listen_addr, "QUIC listener active");

        let relay = quic::QuicRelay::new(config.backend_addr);
        let quic_max_per_ip = config.max_connections_per_ip as usize;
        let quic_ip_counter: ws::IpCounterMap =
            Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));

        loop {
            let connecting = tokio::select! {
                accept_result = endpoint.accept() => {
                    match accept_result {
                        Some(c) => c,
                        None => break, // endpoint closed cleanly
                    }
                }
                _ = shutdown_rx.changed() => {
                    info!("shutdown: QUIC listener stopping");
                    endpoint.close(0u32.into(), b"shutdown");
                    break;
                }
            };
            let relay = relay.clone();
            let ip_counter = Arc::clone(&quic_ip_counter);
            tokio::spawn(async move {
                match connecting.await {
                    Ok(conn) => {
                        // ── Per-IP connection cap (H4) ────────────────────
                        let peer_ip = conn.remote_address().ip();
                        {
                            let mut map = ip_counter.lock().unwrap_or_else(|e| e.into_inner());
                            let count = map.entry(peer_ip).or_insert(0);
                            if *count >= quic_max_per_ip {
                                warn!(%peer_ip, "QUIC: connection rejected — IP rate limit ({quic_max_per_ip}) exceeded");
                                conn.close(0u32.into(), b"rate-limited");
                                return;
                            }
                            *count += 1;
                        }
                        let _ip_guard = ws::IpCountGuard {
                            ip: peer_ip,
                            map: ip_counter,
                        };
                        if let Err(e) = relay.relay_connection(conn).await {
                            tracing::warn!("QUIC connection error: {e:#}");
                        }
                    }
                    Err(e) => {
                        tracing::warn!("QUIC handshake failed: {e}");
                    }
                }
            });
        }
    })
}

fn spawn_ws_listener(
    config: ValidConfig,
    handshake: Arc<latticeshield_crypto::handshake_v2::ServerConfig>,
    metrics_state: Arc<MetricsState>,
    rotate_tx: Arc<watch::Sender<u64>>,
    mut shutdown_rx: tokio::sync::watch::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        // Build TLS acceptor from ws cert+key paths
        let acceptor = match tls::build_acceptor(&config.ws_cert_path, &config.ws_key_path) {
            Ok(a) => Arc::new(a),
            Err(e) => {
                error!(addr = %config.ws_listen_addr, "WS listener TLS setup failed: {e:#}");
                return;
            }
        };

        let listener = match TcpListener::bind(config.ws_listen_addr).await {
            Ok(l) => l,
            Err(e) => {
                error!(addr = %config.ws_listen_addr, "WS listener bind failed: {e}");
                return;
            }
        };
        info!(addr = %config.ws_listen_addr, "WebSocket (WSS) listener active");

        // Per-IP connection counter shared across connection tasks
        let ip_counter: ws::IpCounterMap =
            Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));

        loop {
            let (socket, peer) = tokio::select! {
                accept_result = listener.accept() => {
                    match accept_result {
                        Ok(pair) => pair,
                        Err(e) => {
                            tracing::warn!("WS accept error: {e}");
                            continue;
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    info!("shutdown: WS listener stopping");
                    break;
                }
            };

            let peer_ip = peer.ip();
            let max_per_ip = config.ws_max_connections_per_ip as usize;

            // ── Per-IP rate limiting ──────────────────────────────────────
            {
                let mut map = ip_counter.lock().unwrap_or_else(|e| e.into_inner());
                let count = map.entry(peer_ip).or_insert(0);
                if *count >= max_per_ip {
                    tracing::warn!(%peer, "WS: connection rejected — IP rate limit ({max_per_ip}) exceeded");
                    drop(socket);
                    continue;
                }
                *count += 1;
            }

            let acceptor = Arc::clone(&acceptor);
            let allowed_origins = config.ws_allowed_origins.clone();
            let handshake_timeout =
                std::time::Duration::from_secs(config.ws_handshake_timeout_secs);
            let ip_counter = Arc::clone(&ip_counter);
            let ctx = session::SessionContext {
                handshake: Arc::clone(&handshake),
                listener: "ws",
                // The browser SDK neither sends nor accepts END yet.
                half_close: false,
                drain_stall_limit: session::DRAIN_STALL_LIMIT,
                metrics_state: Arc::clone(&metrics_state),
                rotate_tx: Arc::clone(&rotate_tx),
            };
            let cfg = config.clone();
            let session_shutdown_rx = shutdown_rx.clone();

            tokio::spawn(async move {
                // Decrement IP counter on drop — regardless of outcome
                let _ip_guard = ws::IpCountGuard {
                    ip: peer_ip,
                    map: Arc::clone(&ip_counter),
                };

                // ── TLS handshake ─────────────────────────────────────────
                let tls_stream = match acceptor.accept(socket).await {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::debug!(%peer, "WS TLS handshake failed: {e}");
                        return;
                    }
                };

                // ── WebSocket upgrade with origin check ───────────────────
                let origin_check = ws::OriginCheck { allowed_origins };
                let ws_stream =
                    match tokio_tungstenite::accept_hdr_async(tls_stream, origin_check).await {
                        Ok(s) => s,
                        Err(e) => {
                            tracing::debug!(%peer, "WS upgrade failed: {e}");
                            return;
                        }
                    };

                tracing::debug!(%peer, "WS upgrade complete");

                // ── Wrap as AsyncRead + AsyncWrite and run PQC session ────
                // The handshake timeout is now applied INSIDE session::handle,
                // scoped to the handshake phase only (SEC-H12-1). The relay loop
                // runs without a session-level upper bound.
                let ws_io = ws::WsStream::new(ws_stream);
                match session::handle_with_handshake_timeout(
                    ws_io,
                    peer,
                    ctx,
                    cfg,
                    session_shutdown_rx,
                    handshake_timeout,
                )
                .await
                {
                    Ok(()) => tracing::debug!(%peer, "WS session complete"),
                    Err(e) if e.downcast_ref::<session::HandshakeFailed>().is_some() => {}
                    Err(e) => tracing::warn!(%peer, "WS session error: {e:#}"),
                }
            });
        }
    })
}

fn spawn_metrics_server(
    addr: SocketAddr,
    state: MetricsAppState,
    shutdown_rx: tokio::sync::watch::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let app = metrics_app(state);

        match TcpListener::bind(addr).await {
            Ok(listener) => {
                info!(%addr, "metricas Prometheus disponibles en /metrics");
                let serve = axum::serve(listener, app).with_graceful_shutdown(async move {
                    let _ = shutdown_rx.clone().changed().await;
                });
                if let Err(e) = serve.await {
                    error!(%addr, "error en servidor de metricas: {e}");
                }
            }
            Err(e) => {
                error!(%addr, "no se pudo iniciar servidor de metricas: {e}");
            }
        }
    })
}

async fn metrics_handler(State(state): State<MetricsAppState>) -> impl IntoResponse {
    (
        [
            (CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8"),
            (X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (X_FRAME_OPTIONS, "DENY"),
            (CACHE_CONTROL, "no-store"),
            (CONTENT_SECURITY_POLICY, "default-src 'none'"),
        ],
        state.prometheus_handle.render(),
    )
}

async fn healthz_handler() -> impl IntoResponse {
    (
        [
            (CONTENT_TYPE, "application/json"),
            (CACHE_CONTROL, "no-store"),
        ],
        r#"{"status":"ok"}"#,
    )
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    fn make_test_state() -> MetricsAppState {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        MetricsAppState {
            prometheus_handle: recorder.handle(),
        }
    }

    #[tokio::test]
    async fn post_rotate_returns_404_on_metrics_app() {
        let state = make_test_state();
        let app = metrics_app(state);

        let req = Request::builder()
            .method("POST")
            .uri("/rotate")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn post_vk_token_returns_404_on_metrics_app() {
        let state = make_test_state();
        let app = metrics_app(state);

        let req = Request::builder()
            .method("POST")
            .uri("/vk-token")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn get_metrics_still_returns_200() {
        let state = make_test_state();
        let app = metrics_app(state);

        let req = Request::builder()
            .method("GET")
            .uri("/metrics")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn healthz_returns_200_with_json_body() {
        use axum::body::to_bytes;

        let state = make_test_state();
        let app = metrics_app(state);

        let req = Request::builder()
            .method("GET")
            .uri("/healthz")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let headers = resp.headers();
        assert!(
            headers
                .get("content-type")
                .map(|v| v.to_str().unwrap_or(""))
                .unwrap_or("")
                .starts_with("application/json"),
            "Content-Type must be application/json"
        );
        assert_eq!(
            headers.get("cache-control").map(|v| v.to_str().unwrap()),
            Some("no-store"),
            "Cache-Control must be no-store"
        );

        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        let body_str = std::str::from_utf8(&body).unwrap();
        assert!(
            body_str.contains("\"status\"") && body_str.contains("\"ok\""),
            "body must contain {{\"status\":\"ok\"}}, got: {body_str}"
        );
    }

    #[tokio::test]
    async fn healthz_unknown_method_returns_405() {
        let state = make_test_state();
        let app = metrics_app(state);

        let req = Request::builder()
            .method("POST")
            .uri("/healthz")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    // ── extract_vk_token unit tests (pure, no I/O) ────────────────────────────

    #[test]
    fn extract_vk_token_matches_get_vk_prefix() {
        let req = b"GET /vk/some-uuid-here HTTP/1.1\r\nHost: localhost\r\n\r\n";
        assert_eq!(extract_vk_token(req), Some("some-uuid-here".to_string()));
    }

    #[test]
    fn extract_vk_token_does_not_match_post_vk() {
        // POST /vk/:token must NOT be intercepted — pass through to relay
        let req = b"POST /vk/some-uuid-here HTTP/1.1\r\nHost: localhost\r\n\r\n";
        assert_eq!(extract_vk_token(req), None);
    }

    #[test]
    fn extract_vk_token_does_not_match_put_vk() {
        let req = b"PUT /vk/some-uuid-here HTTP/1.1\r\nHost: localhost\r\n\r\n";
        assert_eq!(extract_vk_token(req), None);
    }

    #[test]
    fn extract_vk_token_does_not_match_non_vk_path() {
        let req = b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
        assert_eq!(extract_vk_token(req), None);
    }

    #[test]
    fn extract_vk_token_does_not_match_root_path() {
        let req = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        assert_eq!(extract_vk_token(req), None);
    }

    #[test]
    fn extract_vk_token_does_not_match_partial_vk_prefix() {
        // /vkinfo does NOT start with /vk/ — must not be intercepted
        let req = b"GET /vkinfo HTTP/1.1\r\nHost: localhost\r\n\r\n";
        assert_eq!(extract_vk_token(req), None);
    }

    #[test]
    fn extract_vk_token_extracts_uuid_v4_token() {
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let req = format!("GET /vk/{uuid} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(extract_vk_token(req.as_bytes()), Some(uuid.to_string()));
    }

    #[test]
    fn extract_vk_token_partial_head_returns_none() {
        // Incomplete head — no \r\n\r\n terminator
        let partial = b"GET /vk/some-token HTTP/1.1\r\nHost: local";
        assert_eq!(extract_vk_token(partial), None);
    }

    // ── read_http_head_inplace unit tests (async, uses make_tls_pair from http_relay) ──

    #[tokio::test]
    async fn read_http_head_returns_complete_on_valid_request() {
        use crate::http_relay::tests_pub::make_tls_pair;
        use tokio::io::AsyncWriteExt as _;

        let (mut client_tls, mut server_tls, _peer) = make_tls_pair().await;
        let req = b"GET /vk/token123 HTTP/1.1\r\nHost: localhost\r\n\r\n";
        client_tls.write_all(req).await.unwrap();
        // Close client write side so server read terminates
        drop(client_tls);

        let mut buf = Vec::new();
        let result = read_http_head_inplace(&mut server_tls, &mut buf).await;
        assert!(
            matches!(result, HeadResult::Complete(_)),
            "expected Complete, got something else"
        );
        assert!(
            buf.windows(4).any(|w| w == b"\r\n\r\n"),
            "buf must contain \\r\\n\\r\\n"
        );
    }

    #[tokio::test]
    async fn read_http_head_returns_too_large_on_oversized_head() {
        use crate::http_relay::tests_pub::make_tls_pair;
        use tokio::io::AsyncWriteExt as _;

        let (mut client_tls, mut server_tls, _peer) = make_tls_pair().await;
        // 9 KiB of garbage with no \r\n\r\n
        let oversized = vec![b'X'; 9 * 1024];
        client_tls.write_all(&oversized).await.unwrap();
        drop(client_tls);

        let mut buf = Vec::new();
        let result = read_http_head_inplace(&mut server_tls, &mut buf).await;
        assert!(
            matches!(result, HeadResult::TooLarge),
            "expected TooLarge for oversized head"
        );
    }

    #[tokio::test]
    async fn read_http_head_returns_eof_on_empty_connection() {
        use crate::http_relay::tests_pub::make_tls_pair;

        let (client_tls, mut server_tls, _peer) = make_tls_pair().await;
        // Drop client immediately — server gets EOF
        drop(client_tls);

        let mut buf = Vec::new();
        let result = read_http_head_inplace(&mut server_tls, &mut buf).await;
        assert!(
            matches!(result, HeadResult::Eof),
            "expected Eof when client drops connection"
        );
    }

    // ── BridgeCommand dispatch tests ─────────────────────────────────────────

    /// Helper: spawn the same command handler task used in server::run(),
    /// returning the mpsc sender and a watch receiver to observe rotate_tx changes.
    fn spawn_cmd_handler(
        metrics_state: Arc<MetricsState>,
        rotate_tx: Arc<watch::Sender<u64>>,
    ) -> (
        tokio::sync::mpsc::Sender<BridgeCommand>,
        watch::Receiver<u64>,
    ) {
        let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::channel::<BridgeCommand>(32);
        let rotate_rx = rotate_tx.subscribe();
        {
            let rotate_tx = Arc::clone(&rotate_tx);
            let metrics_state = Arc::clone(&metrics_state);
            tokio::spawn(async move {
                while let Some(cmd) = cmd_rx.recv().await {
                    match cmd {
                        BridgeCommand::Rotate => {
                            rotate_tx.send_modify(|c| *c += 1);
                            let active = metrics_state
                                .connections_active
                                .load(std::sync::atomic::Ordering::Relaxed);
                            metrics_state
                                .key_rotations_total
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            tracing::info!(
                                active_sessions = active,
                                "BridgeCommand::Rotate executed — key rotation triggered"
                            );
                        }
                        BridgeCommand::Unknown => {
                            tracing::warn!("unknown BridgeCommand received, skipping");
                        }
                    }
                }
            });
        }
        (cmd_tx, rotate_rx)
    }

    #[tokio::test]
    async fn bridge_command_rotate_increments_rotate_tx() {
        let ms = MetricsState::new();
        let (rotate_tx, _) = watch::channel(0u64);
        let rotate_tx = Arc::new(rotate_tx);
        let (cmd_tx, mut rotate_rx) = spawn_cmd_handler(ms, Arc::clone(&rotate_tx));

        cmd_tx.send(BridgeCommand::Rotate).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), rotate_rx.changed())
            .await
            .expect("timeout waiting for rotate_rx")
            .expect("rotate_rx changed failed");
        assert_eq!(
            *rotate_rx.borrow(),
            1,
            "rotate_tx should have been incremented to 1"
        );
    }

    #[tokio::test]
    async fn bridge_command_rotate_increments_key_rotations_metric() {
        let ms = MetricsState::new();
        let (rotate_tx, _) = watch::channel(0u64);
        let rotate_tx = Arc::new(rotate_tx);
        let (cmd_tx, mut rotate_rx) = spawn_cmd_handler(Arc::clone(&ms), Arc::clone(&rotate_tx));

        cmd_tx.send(BridgeCommand::Rotate).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), rotate_rx.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            ms.key_rotations_total
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "key_rotations_total should be 1 after one Rotate"
        );
    }

    #[tokio::test]
    async fn bridge_command_unknown_does_not_touch_rotate_tx_or_metrics() {
        let ms = MetricsState::new();
        let (rotate_tx, _) = watch::channel(0u64);
        let rotate_tx = Arc::new(rotate_tx);
        let (cmd_tx, rotate_rx) = spawn_cmd_handler(Arc::clone(&ms), Arc::clone(&rotate_tx));

        cmd_tx.send(BridgeCommand::Unknown).await.unwrap();
        // Give the handler time to process
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // rotate_rx should NOT have changed
        assert!(
            rotate_rx.has_changed().is_ok_and(|changed| !changed),
            "rotate_tx should NOT change on Unknown command"
        );
        assert_eq!(
            ms.key_rotations_total
                .load(std::sync::atomic::Ordering::Relaxed),
            0,
            "key_rotations_total should remain 0 on Unknown command"
        );
    }

    #[tokio::test]
    async fn bridge_command_multiple_rotates_increment_n_times() {
        let ms = MetricsState::new();
        let (rotate_tx, _) = watch::channel(0u64);
        let rotate_tx = Arc::new(rotate_tx);
        let (cmd_tx, mut rotate_rx) = spawn_cmd_handler(Arc::clone(&ms), Arc::clone(&rotate_tx));

        for _ in 0..3 {
            cmd_tx.send(BridgeCommand::Rotate).await.unwrap();
        }
        // Drop sender so handler task ends after processing all 3
        drop(cmd_tx);
        // Wait until rotate_tx reaches 3 (watch coalesces rapid changes)
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while *rotate_rx.borrow() < 3 {
            if tokio::time::Instant::now() > deadline {
                panic!(
                    "timeout: rotate_tx value is {} (expected 3)",
                    *rotate_rx.borrow()
                );
            }
            let _ =
                tokio::time::timeout(std::time::Duration::from_millis(100), rotate_rx.changed())
                    .await;
        }
        assert_eq!(
            *rotate_rx.borrow(),
            3,
            "rotate_tx value should be 3 after 3 Rotates"
        );
        assert_eq!(
            ms.key_rotations_total
                .load(std::sync::atomic::Ordering::Relaxed),
            3,
            "key_rotations_total should be 3 after 3 Rotates"
        );
    }

    // ── OBS-2: metrics security headers ──────────────────────────────────────

    #[tokio::test]
    async fn metrics_response_has_security_headers() {
        let state = make_test_state();
        let app = metrics_app(state);

        let req = Request::builder()
            .method("GET")
            .uri("/metrics")
            .body(Body::empty())
            .unwrap();

        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let headers = resp.headers();
        assert_eq!(
            headers
                .get("x-content-type-options")
                .map(|v| v.to_str().unwrap()),
            Some("nosniff"),
            "X-Content-Type-Options must be nosniff"
        );
        assert_eq!(
            headers.get("x-frame-options").map(|v| v.to_str().unwrap()),
            Some("DENY"),
            "X-Frame-Options must be DENY"
        );
        assert_eq!(
            headers.get("cache-control").map(|v| v.to_str().unwrap()),
            Some("no-store"),
            "Cache-Control must be no-store"
        );
        assert_eq!(
            headers
                .get("content-security-policy")
                .map(|v| v.to_str().unwrap()),
            Some("default-src 'none'"),
            "Content-Security-Policy must be default-src 'none'"
        );
        // Content-Type must remain unchanged
        assert!(
            headers
                .get("content-type")
                .map(|v| v.to_str().unwrap())
                .unwrap_or("")
                .starts_with("text/plain"),
            "Content-Type must remain text/plain"
        );
    }
}
