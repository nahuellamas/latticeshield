//! Canal admin PQC en :8445 — protocolo v2 con autenticacion mutua + AES-256-GCM.
//!
//! Protocolo: una conexion TCP = un handshake v2 = un comando = una respuesta = close.
//! Autenticacion mutua: el bridge firma el ServerHello con su clave de servidor;
//! el control plane se autentica con su clave admin (`[admin].control_plane_vk_path`),
//! del mismo algoritmo que la clave del servidor.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use latticeshield_crypto::{channel::FrameResult, handshake_v2::ServerConfig, transport};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tracing::{info, warn};

use crate::config::ValidConfig;
use crate::identity::{ControlPlaneVerifyingIdentity, ServerIdentity};
use crate::metrics::MetricsState;
use crate::session::{build_server_config, AcceptedKey};
use crate::vk_share::VkShareStore;

/// Largo maximo de un frame del canal admin (comando o respuesta JSON).
const ADMIN_MAX_FRAME: usize = 64 * 1024;

// ── Protocol Types ─────────────────────────────────────────────────────────────

/// Frame de comando: seq + cmd, serializado como JSON dentro del frame AES-256-GCM.
#[derive(Debug, Serialize, Deserialize)]
pub struct CommandFrame {
    pub seq: u64,
    #[serde(flatten)]
    pub cmd: AdminCommand,
}

/// Comandos aceptados por el canal admin.
/// Exhaustivo: anadir variante nueva DEBE producir error de compilacion si el match no se actualiza.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd")]
pub enum AdminCommand {
    GetMetrics,
    Rotate,
    GetVkToken,
}

/// Respuestas del canal admin.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum AdminResponse {
    Metrics { data: String },
    Rotated { count: u64 },
    VkToken { token: String, url: String },
    Error { message: String },
}

/// Servicios compartidos por todas las conexiones del listener admin.
#[derive(Clone)]
pub struct AdminServices {
    pub identity: Arc<ServerIdentity>,
    /// Configuracion v2 validada al arrancar ([`server_config`]).
    pub handshake: Arc<ServerConfig>,
    pub vk_store: VkShareStore,
    pub metrics_state: Arc<MetricsState>,
    pub rotate_tx: Arc<watch::Sender<u64>>,
    pub prometheus_handle: metrics_exporter_prometheus::PrometheusHandle,
    pub tls_base_url: String,
    /// Contador global de seq de comandos — persiste entre conexiones para prevenir replay.
    pub cmd_seq: Arc<AtomicU64>,
    /// Maximum allowed tokens in the vk-share store (SEC-H10-1b).
    pub vk_share_max_tokens: usize,
}

/// Configuracion de runtime del listener admin.
pub struct AdminListenerConfig {
    pub rate_limit_per_second: u32,
    pub handshake_timeout_secs: u64,
}

// ── Sequence number validation (pure fn — testable without I/O) ──────────────

/// Retorna true si `seq` es estrictamente mayor que `last_seen`.
/// seq=0 siempre rechazado (last_seen inicia en 0, primer seq valido es 1+).
pub fn is_seq_valid(seq: u64, last_seen: u64) -> bool {
    seq > last_seen
}

// ── Handshake ─────────────────────────────────────────────────────────────────

/// Configuracion v2 del listener admin: clave del servidor, `[crypto].allowed_suites`
/// y autenticacion del cliente siempre exigida contra la VK del control plane.
pub fn server_config(
    config: &ValidConfig,
    identity: &ServerIdentity,
    cp_vk: &ControlPlaneVerifyingIdentity,
) -> anyhow::Result<ServerConfig> {
    let accepted = AcceptedKey {
        key: &cp_vk.verifying_key,
        path: config
            .admin_control_plane_vk_path
            .as_deref()
            .unwrap_or(std::path::Path::new("")),
        setting: "[admin].control_plane_vk_path",
        keygen: "latticeshield-bridge admin-keygen <dir>",
    };
    build_server_config(config, identity, Some(accepted))
}

// ── Connection Handler ────────────────────────────────────────────────────────

async fn handle_admin_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    services: AdminServices,
    handshake_timeout_secs: u64,
) -> anyhow::Result<()> {
    // Handshake v2 con timeout; el transporte ya le informa el motivo al peer.
    let established = match tokio::time::timeout(
        Duration::from_secs(handshake_timeout_secs),
        transport::server_handshake(
            &mut stream,
            &services.handshake,
            &mut OsRng,
            ADMIN_MAX_FRAME,
        ),
    )
    .await
    {
        Err(_elapsed) => {
            warn!(%peer, "admin: handshake timeout");
            return Ok(());
        }
        Ok(Err(e)) => {
            match crate::session::sent_reason(&e) {
                Some(reason) => warn!(%peer, %reason, "admin: handshake failed: {e}"),
                None => warn!(%peer, "admin: handshake failed: {e}"),
            }
            services
                .metrics_state
                .channel_errors_total
                .fetch_add(1, Ordering::Relaxed);
            metrics::counter!(crate::metrics::CHANNEL_ERRORS).increment(1);
            return Ok(());
        }
        Ok(Ok(est)) => est,
    };
    info!(
        %peer,
        suite = %established.suite,
        client_key = %format!("SHA-384:{}", established.peer_fingerprint.as_deref().unwrap_or("")),
        "admin: control plane autenticado"
    );
    let mut channel = established.channel;

    // Read one command frame. A rotation started by the peer is accepted (L68 item 4);
    // any read or write error closes the connection.
    let frame_bytes = loop {
        match channel.read_frame(&mut stream).await {
            Ok(FrameResult::Data(b)) => break b,
            Ok(FrameResult::KeyRotate(_)) => {
                if channel.send_epoch_behind() {
                    let mut salt = [0u8; 32];
                    OsRng.fill_bytes(&mut salt);
                    channel.send_key_rotate(&mut stream, &salt).await?;
                }
            }
            Ok(FrameResult::End) => {
                warn!(%peer, "admin: error leyendo frame: invalid frame: unexpected END record");
                return Ok(());
            }
            Err(e) => {
                warn!(%peer, "admin: error leyendo frame: {e}");
                return Ok(());
            }
        }
    };

    let cmd_frame: CommandFrame = match serde_json::from_slice(&frame_bytes) {
        Ok(f) => f,
        Err(_) => {
            warn!(%peer, "admin: malformed JSON command");
            return Ok(());
        }
    };

    // Sequence number check — global, persiste entre conexiones para prevenir replay.
    let last_seen_seq = services.cmd_seq.load(Ordering::SeqCst);
    if !is_seq_valid(cmd_frame.seq, last_seen_seq) {
        warn!(%peer, seq=%cmd_frame.seq, last_seen=%last_seen_seq, "admin: sequence violation");
        return Ok(());
    }
    services.cmd_seq.fetch_max(cmd_frame.seq, Ordering::SeqCst);

    // Dispatch command
    let response = match cmd_frame.cmd {
        AdminCommand::GetMetrics => handle_get_metrics(&services.prometheus_handle),
        AdminCommand::Rotate => handle_rotate(&services.rotate_tx, &services.metrics_state),
        AdminCommand::GetVkToken => handle_get_vk_token(
            &services.vk_store,
            &services.identity,
            &services.tls_base_url,
            services.vk_share_max_tokens,
        ),
    };

    let resp_bytes = serde_json::to_vec(&response)?;
    channel.write_frame(&mut stream, &resp_bytes).await?;

    Ok(())
}

// ── Command Handlers ─────────────────────────────────────────────────────────

fn handle_get_metrics(
    prometheus_handle: &metrics_exporter_prometheus::PrometheusHandle,
) -> AdminResponse {
    AdminResponse::Metrics {
        data: prometheus_handle.render(),
    }
}

fn handle_rotate(rotate_tx: &watch::Sender<u64>, metrics_state: &MetricsState) -> AdminResponse {
    rotate_tx.send_modify(|c| *c += 1);
    let count = metrics_state
        .connections_active
        .load(std::sync::atomic::Ordering::Relaxed);
    AdminResponse::Rotated { count }
}

fn handle_get_vk_token(
    vk_store: &VkShareStore,
    identity: &ServerIdentity,
    tls_base_url: &str,
    max_tokens: usize,
) -> AdminResponse {
    let ttl = std::time::Duration::from_secs(crate::vk_share::DEFAULT_TOKEN_TTL_SECS);
    match crate::vk_share::create_token(vk_store, &identity.verifying_key, ttl, max_tokens) {
        Ok((token, _fingerprint)) => {
            let url = format!("{}/vk/{}", tls_base_url, token);
            AdminResponse::VkToken { token, url }
        }
        Err(crate::vk_share::VkShareError::TooManyTokens) => {
            tracing::warn!("admin: vk-share token store full (cap={max_tokens})");
            AdminResponse::Error {
                message: "vk share token store full".to_string(),
            }
        }
    }
}

// ── Listener ─────────────────────────────────────────────────────────────────

pub fn spawn_admin_listener(
    listen_addr: SocketAddr,
    services: AdminServices,
    config: AdminListenerConfig,
    mut shutdown_rx: watch::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let listener = match TcpListener::bind(listen_addr).await {
            Ok(l) => l,
            Err(e) => {
                tracing::error!(%listen_addr, "admin: no se pudo bindear el listener: {e}");
                return;
            }
        };
        info!(%listen_addr, "admin PQC listener activo — protocolo v2 con autenticacion mutua");

        let mut rate_window_start = Instant::now();
        let mut rate_count: u32 = 0;

        loop {
            let (stream, peer) = tokio::select! {
                accept_result = listener.accept() => {
                    match accept_result {
                        Ok(pair) => pair,
                        Err(e) => {
                            warn!("admin: accept error: {e}");
                            continue;
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    info!("shutdown: admin listener stopping");
                    break;
                }
            };

            // Rate limiting
            if rate_window_start.elapsed() >= Duration::from_secs(1) {
                rate_window_start = Instant::now();
                rate_count = 0;
            }
            rate_count += 1;
            if rate_count > config.rate_limit_per_second {
                warn!(%peer, "admin: connection dropped — rate limit exceeded");
                drop(stream);
                continue;
            }

            let services = services.clone();
            let timeout_secs = config.handshake_timeout_secs;

            tokio::spawn(async move {
                if let Err(e) = handle_admin_connection(stream, peer, services, timeout_secs).await
                {
                    warn!(%peer, "admin: connection error: {e:#}");
                }
            });
        }
    })
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_frame_get_metrics_roundtrip() {
        let frame = CommandFrame {
            seq: 1,
            cmd: AdminCommand::GetMetrics,
        };
        let json = serde_json::to_string(&frame).unwrap();
        let decoded: CommandFrame = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.seq, 1);
        assert!(matches!(decoded.cmd, AdminCommand::GetMetrics));
    }

    #[test]
    fn command_frame_rotate_roundtrip() {
        let frame = CommandFrame {
            seq: 2,
            cmd: AdminCommand::Rotate,
        };
        let json = serde_json::to_string(&frame).unwrap();
        let decoded: CommandFrame = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.seq, 2);
        assert!(matches!(decoded.cmd, AdminCommand::Rotate));
    }

    #[test]
    fn command_frame_get_vk_token_roundtrip() {
        let frame = CommandFrame {
            seq: 3,
            cmd: AdminCommand::GetVkToken,
        };
        let json = serde_json::to_string(&frame).unwrap();
        let decoded: CommandFrame = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.seq, 3);
        assert!(matches!(decoded.cmd, AdminCommand::GetVkToken));
    }

    #[test]
    fn command_frame_unknown_cmd_fails() {
        let json = r#"{"seq":1,"cmd":"DeleteAll"}"#;
        let result = serde_json::from_str::<CommandFrame>(json);
        assert!(
            result.is_err(),
            "unknown cmd variant must fail deserialization"
        );
    }

    #[test]
    fn seq_zero_rejected() {
        assert!(!is_seq_valid(0, 0), "seq=0 should always be rejected");
    }

    #[test]
    fn seq_one_accepted_after_zero() {
        assert!(
            is_seq_valid(1, 0),
            "seq=1 should be accepted after last_seen=0"
        );
    }

    #[test]
    fn seq_replay_same_rejected() {
        assert!(
            !is_seq_valid(5, 5),
            "same seq as last_seen should be rejected"
        );
    }

    #[test]
    fn seq_old_rejected() {
        assert!(
            !is_seq_valid(3, 5),
            "seq older than last_seen should be rejected"
        );
    }

    /// Un END en lugar del comando cierra la conexion sin respuesta, igual que un tipo
    /// de frame desconocido.
    #[tokio::test]
    async fn end_record_closes_the_connection_like_an_unknown_frame_type() {
        use latticeshield_crypto::handshake_v2::ClientConfig;
        use latticeshield_crypto::sig::{self, SigningKey};
        use latticeshield_crypto::suite::{SignatureAlgorithm, SuiteId};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const LIMIT: Duration = Duration::from_secs(10);
        let suites = vec![SuiteId::P384MlKem1024];
        for end in [true, false] {
            let sk = || SigningKey::from_seed(SignatureAlgorithm::MlDsa87, &[7; 32]).unwrap();
            let vk = sk().verifying_key();
            let (cp_sk, cp_vk) = sig::generate(SignatureAlgorithm::MlDsa87, &mut OsRng);
            let server = ServerConfig::new(suites.clone(), sk(), Some(vec![cp_vk]));
            let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
            let services = AdminServices {
                identity: Arc::new(ServerIdentity {
                    signing_key: sk(),
                    verifying_key: vk.clone(),
                }),
                handshake: Arc::new(server.unwrap()),
                vk_store: crate::vk_share::new_store(),
                metrics_state: MetricsState::new(),
                rotate_tx: Arc::new(watch::channel(0u64).0),
                prometheus_handle: recorder.handle(),
                tls_base_url: String::new(),
                cmd_seq: Arc::new(AtomicU64::new(0)),
                vk_share_max_tokens: 1,
            };
            let metrics_state = Arc::clone(&services.metrics_state);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let (stream, peer) = listener.accept().await.unwrap();
                handle_admin_connection(stream, peer, services, 10).await
            });

            let mut client = TcpStream::connect(addr).await.unwrap();
            let config = ClientConfig::new(suites.clone(), vk, Some(cp_sk)).unwrap();
            let mut channel = tokio::time::timeout(
                LIMIT,
                transport::client_handshake(&mut client, &config, &mut OsRng, ADMIN_MAX_FRAME),
            )
            .await
            .unwrap()
            .unwrap()
            .channel;
            if end {
                channel.send_end(&mut client).await.unwrap();
            } else {
                client.write_all(&[0x05]).await.unwrap();
            }
            let result = tokio::time::timeout(LIMIT, task).await.unwrap().unwrap();
            assert!(result.is_ok(), "end={end}: {result:?}");
            let mut answer = Vec::new();
            tokio::time::timeout(LIMIT, client.read_to_end(&mut answer))
                .await
                .unwrap()
                .unwrap();
            assert!(answer.is_empty(), "end={end}: {answer:?}");
            assert_eq!(
                metrics_state.channel_errors_total.load(Ordering::Relaxed),
                0
            );
        }
    }
}
