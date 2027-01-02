//! LatticeShield Bridge — quantum-safe reverse proxy.
//!
//! Usage:
//!   latticeshield-bridge run [--config <path>]
//!   latticeshield-bridge keygen <dir> [--algorithm ml-dsa-87|ml-dsa-65] [--force]   (default ml-dsa-87)
//!   latticeshield-bridge tls-keygen <dir> [--force]
//!   latticeshield-bridge admin-keygen <dir> [--algorithm ml-dsa-87|ml-dsa-65] [--force]   (default ml-dsa-87)
//!
//! The key generation commands refuse to overwrite existing files unless `--force`.

use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use latticeshield_crypto::suite::SignatureAlgorithm;

mod abort;
mod admin;
mod config;
mod control_plane;
mod http_relay;
pub(crate) mod identity;
mod metrics;
mod quic;
mod server;
mod session;
mod tls;
mod vk_share;
mod ws;

#[cfg(test)]
mod tests;

#[derive(Parser)]
#[command(
    name = "latticeshield-bridge",
    version,
    about = "Quantum-safe reverse proxy — protocol v2 (default suite P-384 + ML-KEM-1024 + ML-DSA-87)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the bridge (default operation)
    Run {
        /// Path to config.toml
        #[arg(long, default_value = "./config.toml")]
        config: PathBuf,
    },
    /// Generate the bridge server key pair (v2 key files)
    Keygen {
        /// Directory to write server.sk and server.vk
        dir: PathBuf,
        /// Signature algorithm (ML-DSA-87 serves p384-mlkem1024, ML-DSA-65 serves x25519-mlkem768)
        #[arg(long, default_value = "ml-dsa-87", value_parser = identity::algorithm_value_parser())]
        algorithm: SignatureAlgorithm,
        /// Overwrite existing files (the previous key is lost)
        #[arg(long)]
        force: bool,
    },
    /// Generate TLS keypair for the TLS listener
    TlsKeygen {
        /// Directory to write tls.crt and tls.key
        dir: PathBuf,
        /// Overwrite existing files (the previous key is lost)
        #[arg(long)]
        force: bool,
    },
    /// Generate the admin control plane key pair (v2 key files)
    AdminKeygen {
        /// Directory to write admin.sk and admin.vk
        dir: PathBuf,
        /// Signature algorithm (ML-DSA-87 serves p384-mlkem1024, ML-DSA-65 serves x25519-mlkem768)
        #[arg(long, default_value = "ml-dsa-87", value_parser = identity::algorithm_value_parser())]
        algorithm: SignatureAlgorithm,
        /// Overwrite existing files (the previous key is lost)
        #[arg(long)]
        force: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // One rustls crypto provider for the whole process: the control-plane HTTP
    // client (reqwest, `*-no-provider`) panics with "No provider set" without it.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cli = Cli::parse();

    match cli.command {
        Commands::Run { config } => {
            // The file gives the log level; validation logs warnings, so it runs
            // only once logging is initialised.
            let config = config::Config::read(&config)?;

            tracing_subscriber::fmt()
                .with_env_filter(
                    std::env::var("RUST_LOG").unwrap_or_else(|_| config.logging.level.clone()),
                )
                .init();
            let config = config.validate()?;

            tracing::info!(
                version = env!("CARGO_PKG_VERSION"),
                protocol = "v2",
                listen = %config.listen_addr,
                backend = %config.backend_addr,
                metrics = %config.metrics_addr,
                "LatticeShield Bridge starting"
            );

            server::run(config).await
        }
        Commands::Keygen {
            dir,
            algorithm,
            force,
        } => {
            identity::refuse_overwrite(&dir, ["server.sk", "server.vk"], force)?;
            identity::ServerIdentity::generate_and_save(&dir, algorithm)?;
            Ok(())
        }
        Commands::TlsKeygen { dir, force } => {
            #[cfg(feature = "tls-keygen")]
            {
                identity::refuse_overwrite(&dir, ["tls.crt", "tls.key"], force)?;
                tls::generate_self_signed(&dir)?;
            }
            #[cfg(not(feature = "tls-keygen"))]
            {
                let _ = (dir, force);
                eprintln!("tls-keygen feature not enabled — rebuild with --features tls-keygen");
            }
            Ok(())
        }
        Commands::AdminKeygen {
            dir,
            algorithm,
            force,
        } => {
            identity::refuse_overwrite(&dir, ["admin.sk", "admin.vk"], force)?;
            admin_keygen(&dir, algorithm)?;
            Ok(())
        }
    }
}

fn admin_keygen(dir: &Path, alg: SignatureAlgorithm) -> anyhow::Result<()> {
    let vk = identity::save_key_pair(dir, "admin", alg)?;
    println!("Admin keypair generado exitosamente:");
    println!(
        "  Signing key:    {} (0600 — para el control plane, mantener SECRETO)",
        dir.join("admin.sk").display()
    );
    println!(
        "  Verifying key:  {} (0644 — copiar al bridge en admin.control_plane_vk_path)",
        dir.join("admin.vk").display()
    );
    println!("  Algorithm:      {}", alg);
    println!(
        "  Fingerprint:    SHA-384:{}",
        latticeshield_crypto::keyfile::fingerprint(&vk)
    );
    Ok(())
}
