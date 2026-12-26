//! LatticeShield unified key management CLI.
//!
//! Usage:
//!   latticeshield                              # Shows welcome banner
//!   latticeshield keygen server <dir> [--algorithm ml-dsa-87|ml-dsa-65]  # default ml-dsa-87; server.sk + server.vk
//!   latticeshield keygen client <dir> [--algorithm ml-dsa-87|ml-dsa-65]  # default ml-dsa-87; client.sk + client.vk
//!   latticeshield keygen tls <dir>             # Generate tls.crt + tls.key
//!   latticeshield vk-info <path>               # Show VK algorithm, size + SHA-384 fingerprint
//!   latticeshield vk-share --admin-addr ...    # Request one-time VK download URL via PQC admin channel

use clap::{Parser, Subcommand};
use colored::Colorize;
use std::path::{Path, PathBuf};

use latticeshield_crypto::channel::FrameResult;
use latticeshield_crypto::handshake_v2::{ClientConfig, HandshakeError};
use latticeshield_crypto::suite::{suites_for_algorithm, SignatureAlgorithm};
use latticeshield_crypto::transport::{self, TransportError};
use latticeshield_crypto::wire::ErrorReason;
use rand_core::{OsRng, RngCore};

// ── Local admin protocol types (mirrors latticeshield-bridge::admin, not re-exported) ──

#[derive(serde::Serialize)]
struct CommandFrame {
    seq: u64,
    cmd: &'static str,
}

#[derive(serde::Deserialize)]
#[serde(tag = "type")]
enum AdminResponse {
    VkToken {
        token: String,
        url: String,
    },
    Error {
        message: String,
    },
    #[serde(other)]
    Unknown,
}

// ── CLI definition ───────────────────────────────────────────────────────────

#[derive(Parser)]
#[command(
    name = "latticeshield",
    version,
    about = "LatticeShield unified key management CLI",
    disable_help_subcommand = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate cryptographic key material
    Keygen {
        #[command(subcommand)]
        target: KeygenTarget,
    },
    /// Show algorithm, raw size and SHA-384 fingerprint of a v2 verifying key file
    VkInfo {
        /// Path to a v2 .vk file (server.vk, client.vk or admin.vk)
        path: PathBuf,
    },
    /// Request a one-time VK download URL via the PQC admin channel
    /// (protocol v2; the admin key must have the bridge key's algorithm)
    VkShare {
        /// TCP address of the bridge admin channel
        #[arg(long, default_value = "127.0.0.1:8445")]
        admin_addr: String,

        /// Path to the bridge's v2 verifying key (server.vk) — used to authenticate the bridge
        #[arg(long)]
        bridge_vk: PathBuf,

        /// Path to the admin v2 signing key (admin.sk, with admin.vk next to it) — used for mutual auth with the bridge
        #[arg(long)]
        admin_sk: PathBuf,
    },
}

#[derive(Subcommand)]
enum KeygenTarget {
    /// Generate server keypair — server.sk (0600) + server.vk (0644)
    Server {
        /// Directory to write keys into (created if absent)
        #[arg(default_value = "./keys")]
        dir: PathBuf,
        /// Signature algorithm of the key pair
        #[arg(long, default_value = "ml-dsa-87", value_parser = latticeshield_bridge::identity::algorithm_value_parser())]
        algorithm: SignatureAlgorithm,
    },
    /// Generate client keypair — client.sk (0600) + client.vk (0644)
    Client {
        /// Directory to write keys into (created if absent)
        #[arg(default_value = "./keys")]
        dir: PathBuf,
        /// Signature algorithm of the key pair
        #[arg(long, default_value = "ml-dsa-87", value_parser = latticeshield_bridge::identity::algorithm_value_parser())]
        algorithm: SignatureAlgorithm,
    },
    /// Generate self-signed TLS certificate — tls.crt (0644) + tls.key (0600)
    Tls {
        /// Directory to write cert+key into (created if absent)
        #[arg(default_value = "./keys")]
        dir: PathBuf,
    },
}

// ── PQC admin channel client ─────────────────────────────────────────────────

const ADMIN_TIMEOUT_SECS: u64 = 10;

const ADMIN_MAX_FRAME: usize = 64 * 1024;

const REJECTED_ADMIN_KEY: &str = "the bridge rejected the admin key (--admin-sk)\n\
     hint: the bridge accepts only the admin key whose .vk is configured as [admin].control_plane_vk_path";

fn handshake_error(e: TransportError) -> anyhow::Error {
    match e {
        TransportError::PeerReported(
            ErrorReason::AuthenticationFailed | ErrorReason::ClientAuthRequired,
        ) => anyhow::anyhow!("admin handshake failed: {REJECTED_ADMIN_KEY}"),
        TransportError::PeerReported(r) => {
            anyhow::anyhow!("admin handshake failed: the bridge reported {r:?}: {r}")
        }
        TransportError::Handshake(HandshakeError::ServerAuthenticationFailed) => {
            anyhow::anyhow!("bridge authentication failed — is --bridge-vk correct?")
        }
        e => anyhow::anyhow!("admin handshake failed: {e}"),
    }
}

/// After a handshake with client authentication, a failed exchange is the
/// bridge refusing the admin key (it reports that after the client returned).
fn rejected(what: &str, e: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!("{what}: {REJECTED_ADMIN_KEY}\ncause: {e}")
}

async fn cmd_vk_share(
    admin_addr: &str,
    bridge_vk_path: &Path,
    admin_sk_path: &Path,
) -> anyhow::Result<()> {
    use anyhow::Context;

    let bridge_vk = latticeshield_client::identity::load_verifying_key(bridge_vk_path)
        .with_context(|| format!("loading bridge VK from {}", bridge_vk_path.display()))?;
    let admin_sk = latticeshield_bridge::identity::ServerIdentity::load(admin_sk_path)
        .map_err(|e| {
            latticeshield_client::identity::verifying_key_given_as_signing_key(admin_sk_path, &e)
                .unwrap_or(e)
        })
        .with_context(|| format!("loading admin SK from {}", admin_sk_path.display()))?
        .signing_key;

    // The negotiated suite has the bridge key's algorithm; the admin key must match.
    let alg = bridge_vk.algorithm();
    let admin_alg = admin_sk.algorithm();
    if admin_alg != alg {
        anyhow::bail!(
            "admin key {} is an {admin_alg} key, but the bridge key {} is {alg}; generate an admin key with `latticeshield-bridge admin-keygen <dir> --algorithm {}`",
            admin_sk_path.display(),
            bridge_vk_path.display(),
            alg.cli_name(),
        );
    }
    let config = ClientConfig::new(suites_for_algorithm(alg), bridge_vk, Some(admin_sk))
        .map_err(|e| anyhow::anyhow!("admin handshake configuration: {e}"))?;

    // Wrap the entire network operation in a single timeout
    tokio::time::timeout(
        std::time::Duration::from_secs(ADMIN_TIMEOUT_SECS),
        run_admin_command(admin_addr, &config),
    )
    .await
    .map_err(|_| {
        anyhow::anyhow!(
            "admin channel timed out after {ADMIN_TIMEOUT_SECS}s — is {admin_addr} reachable?"
        )
    })?
}

async fn run_admin_command(admin_addr: &str, config: &ClientConfig) -> anyhow::Result<()> {
    use anyhow::Context;

    // TCP connect — set_nodelay prevents Nagle from batching small handshake writes
    let mut stream = tokio::net::TcpStream::connect(admin_addr)
        .await
        .with_context(|| format!("connecting to admin channel at {admin_addr}"))?;
    stream.set_nodelay(true).context("set_nodelay")?;

    let mut channel = transport::client_handshake(&mut stream, config, &mut OsRng, ADMIN_MAX_FRAME)
        .await
        .map_err(handshake_error)?
        .channel;

    // Microsecond timestamp as seq — monotonically increasing, collision-safe within a session
    let seq = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as u64;

    let cmd = serde_json::to_vec(&CommandFrame {
        seq,
        cmd: "GetVkToken",
    })?;
    channel
        .write_frame(&mut stream, &cmd)
        .await
        .map_err(|e| rejected("writing command frame", e))?;

    // Read the answer; a rotation started by the bridge is answered once.
    // Any read or write error ends the command (the connection is dropped).
    let mut first = true;
    let resp_bytes = loop {
        let frame = channel.read_frame(&mut stream).await;
        let frame = match frame {
            Ok(f) => f,
            Err(e) if first => return Err(rejected("reading response frame", e)),
            Err(e) => return Err(anyhow::anyhow!("reading response frame: {e}")),
        };
        first = false;
        match frame {
            FrameResult::Data(b) => break b,
            FrameResult::KeyRotate(_) => {
                if channel.send_epoch_behind() {
                    let mut nonce = [0u8; 32];
                    OsRng.fill_bytes(&mut nonce);
                    channel
                        .send_key_rotate(&mut stream, &nonce)
                        .await
                        .context("answering key rotation")?;
                }
            }
        }
    };

    let resp: AdminResponse =
        serde_json::from_slice(&resp_bytes).context("parsing admin response")?;

    match resp {
        AdminResponse::VkToken { token, url } => {
            println!("One-time VK download URL:");
            println!("  {url}");
            println!("Token: {token}");
            println!("Expires in: 10 minutes (600 seconds)");
        }
        AdminResponse::Error { message } => {
            anyhow::bail!("admin error: {message}");
        }
        AdminResponse::Unknown => {
            anyhow::bail!("unexpected response type from bridge");
        }
    }

    Ok(())
}

// ── Banner ───────────────────────────────────────────────────────────────────

fn print_banner() {
    let top = "╔══════════════════════════════════════════════════════════╗";
    let bottom = "╚══════════════════════════════════════════════════════════╝";
    let empty = "║                                                          ║";

    println!("{}", top.cyan());
    println!("{}", empty.cyan());
    println!(
        "{}",
        "║                        ╔══╦══╦══╗                        ║".cyan()
    );
    println!(
        "{}",
        "║                        ║  ║██║  ║                        ║".cyan()
    );
    println!(
        "{}",
        "║                        ╠══╬══╬══╣                        ║".cyan()
    );
    println!(
        "{}",
        "║                        ║██║  ║██║                        ║".cyan()
    );
    println!(
        "{}",
        "║                        ╠══╩══╩══╣                        ║".cyan()
    );
    println!(
        "{}",
        "║                         ╲  LS  ╱                         ║".cyan()
    );
    println!(
        "{}",
        "║                          ╲    ╱                          ║".cyan()
    );
    println!(
        "{}",
        "║                           ╲  ╱                           ║".cyan()
    );
    println!(
        "{}",
        "║                            ╲╱                            ║".cyan()
    );
    println!("{}", empty.cyan());

    let title = "   LatticeShield CLI";
    let title_pad = " ".repeat(58usize.saturating_sub(title.len()));
    print!("{}", "║".cyan());
    print!("{}", title.bold().white());
    println!("{}", format!("{}║", title_pad).cyan());

    let version = format!("   v{}", env!("CARGO_PKG_VERSION"));
    let ver_pad = " ".repeat(58usize.saturating_sub(version.len()));
    print!("{}", "║".cyan());
    print!("{}", version.white());
    println!("{}", format!("{}║", ver_pad).cyan());

    let subtitle = "   Post-Quantum Security for the Edge";
    let sub_pad = " ".repeat(58usize.saturating_sub(subtitle.len()));
    print!("{}", "║".cyan());
    print!("{}", subtitle.white());
    println!("{}", format!("{}║", sub_pad).cyan());

    println!("{}", empty.cyan());
    println!("{}", bottom.cyan());
    println!();
    println!("COMMANDS:");
    println!("  keygen server <dir>    Generate server keys (--algorithm ml-dsa-87|ml-dsa-65, default ml-dsa-87)");
    println!("  keygen client <dir>    Generate client keys (--algorithm ml-dsa-87|ml-dsa-65, default ml-dsa-87)");
    println!("  keygen tls <dir>       Generate TLS certificate (rcgen)");
    println!("  vk-info <path>         Show verifying key algorithm and fingerprint");
    println!("  vk-share               Request one-time VK URL via PQC admin channel");
    println!();
    println!("Run 'latticeshield <command> --help' for more info.");
}

// ── Entry point ──────────────────────────────────────────────────────────────

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        None => {
            print_banner();
            Ok(())
        }
        Some(Commands::Keygen { target }) => match target {
            KeygenTarget::Server { dir, algorithm } => {
                latticeshield_bridge::identity::ServerIdentity::generate_and_save(&dir, algorithm)
            }
            KeygenTarget::Client { dir, algorithm } => {
                latticeshield_client::identity::ClientIdentity::generate_and_save(&dir, algorithm)
            }
            KeygenTarget::Tls { dir } => latticeshield_bridge::tls::generate_self_signed(&dir),
        },
        Some(Commands::VkInfo { path }) => {
            let vk = latticeshield_client::identity::load_any_verifying_key(&path)?;
            let fp = latticeshield_client::identity::fingerprint(&vk);
            let alg = vk.algorithm();
            println!("File:        {}", path.display());
            println!("Algorithm:   {alg}");
            println!(
                "Size:        {} bytes (raw verifying key)",
                vk.as_bytes().len()
            );
            println!("Fingerprint: SHA-384:{fp}");
            Ok(())
        }
        Some(Commands::VkShare {
            admin_addr,
            bridge_vk,
            admin_sk,
        }) => tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(cmd_vk_share(&admin_addr, &bridge_vk, &admin_sk)),
    }
}
