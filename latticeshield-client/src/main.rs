//! LatticeShield Client Proxy — entrypoint.
//!
//! Acepta conexiones TCP locales y las reenvía al bridge PQC
//! usando el handshake híbrido X25519 + ML-KEM-768 + ML-DSA-65.

use latticeshield_client::config;
use latticeshield_client::identity;
use latticeshield_client::server;

use std::path::PathBuf;

use clap::Parser;

#[derive(Parser)]
#[command(
    name = "latticeshield-client",
    version,
    about = "LatticeShield PQC Client Proxy"
)]
struct Cli {
    #[arg(long, default_value = "./latticeshield-client.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    // Cargar configuracion
    let config = config::ClientConfig::load(&cli.config)?;

    // Inicializar tracing
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| config.log_level.clone()))
        .init();

    // Pinned bridge key and optional client identity (v2 key files, v1 wire)
    let (vk, client_identity) =
        identity::load_v1_keys(&config.server_vk_path, config.client_sk_path.as_deref())?;

    // Arrancar servidor
    server::run(config, vk, client_identity).await?;

    Ok(())
}
