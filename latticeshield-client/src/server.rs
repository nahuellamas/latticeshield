//! TCP listener del cliente proxy: acepta conexiones de aplicaciones locales
//! y las retransmite al bridge PQC.

use std::sync::Arc;

use tokio::net::TcpListener;
use tracing::info;

use latticeshield_crypto::handshake_v2::ClientConfig;

use crate::client_session;
use crate::config::ValidClientConfig;
use crate::pool::ConnectionPool;

/// Arranca el listener TCP y acepta conexiones indefinidamente.
///
/// Cada conexion se maneja en una task tokio separada via `client_session::handle`.
/// `handshake` es la configuracion v2 validada al arrancar
/// (`identity::load_handshake_config`).
pub async fn run(config: ValidClientConfig, handshake: Arc<ClientConfig>) -> anyhow::Result<()> {
    let pool = Arc::new(ConnectionPool::new(config.bridge_addr, config.pool.clone()));

    let pool_for_warmer = Arc::clone(&pool);
    tokio::spawn(async move { pool_for_warmer.warm_loop().await });

    let listener = TcpListener::bind(config.listen_addr).await?;
    info!(addr = %config.listen_addr, "LatticeShield Client listening");
    info!(bridge = %config.bridge_addr, "targeting bridge");

    #[cfg(unix)]
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    loop {
        #[cfg(unix)]
        let shutdown_future = async {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = sigterm.recv() => {},
            }
        };
        #[cfg(not(unix))]
        let shutdown_future = tokio::signal::ctrl_c();

        tokio::select! {
            result = listener.accept() => {
                let (stream, peer) = result?;
                let config = config.clone();
                let handshake = Arc::clone(&handshake);
                let pool = Arc::clone(&pool);
                tokio::spawn(async move {
                    if let Err(e) = client_session::handle(stream, peer, config, handshake, pool, None).await {
                        tracing::warn!(peer = %peer, "session error: {e}");
                    }
                });
            }
            _ = shutdown_future => {
                info!("shutdown signal received — stopping accept loop");
                pool.shutdown().await;
                return Ok(());
            }
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use latticeshield_crypto::sig;
    use latticeshield_crypto::suite::{SignatureAlgorithm, SuiteId};
    use rand_core::OsRng;
    use tokio::net::TcpStream;

    use crate::config::{PoolConfig, ReconnectConfig};

    #[tokio::test]
    async fn run_binds_and_accepts() {
        let (_sk, vk) = sig::generate(SignatureAlgorithm::MlDsa87, &mut OsRng);
        let handshake =
            Arc::new(ClientConfig::new(vec![SuiteId::P384MlKem1024], vk, None).unwrap());

        // Bind a port=0 to get an ephemeral port, then build config with that addr
        let temp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_addr = temp_listener.local_addr().unwrap();
        drop(temp_listener); // release so server::run can bind it

        let config = ValidClientConfig {
            listen_addr,
            bridge_addr: "127.0.0.1:8443".parse().unwrap(),
            server_vk_path: PathBuf::from("./keys/server.vk"),
            client_sk_path: None,
            suites: vec![SuiteId::P384MlKem1024],
            max_frame_size: 65536,
            half_close_idle_timeout_secs: 600,
            log_level: "info".to_string(),
            pool: PoolConfig::default(),
            reconnect: ReconnectConfig::default(),
        };

        let task = tokio::spawn(run(config, handshake));

        // Give server a moment to bind
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        // Connect to the server
        let result = TcpStream::connect(listen_addr).await;
        assert!(
            result.is_ok(),
            "should be able to connect to running server"
        );

        task.abort();
    }
}
