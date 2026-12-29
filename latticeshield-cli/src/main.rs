//! LatticeShield unified key management CLI.
//!
//! Usage:
//!   latticeshield                              # Shows welcome banner
//!   latticeshield keygen server <dir> [--algorithm ml-dsa-87|ml-dsa-65] [--force]  # default ml-dsa-87; server.sk + server.vk
//!   latticeshield keygen client <dir> [--algorithm ml-dsa-87|ml-dsa-65] [--force]  # default ml-dsa-87; client.sk + client.vk
//!   latticeshield keygen tls <dir> [--force]   # Generate tls.crt + tls.key
//!   latticeshield keygen release <dir> [--force]  # ML-DSA-87 release.sk + release.vk
//!   latticeshield keygen audit <dir> [--force]  # audit log keys: audit-slh.{sk,vk} + audit-mldsa.{sk,vk}
//!   latticeshield release sign --sk <file> --tag <tag> <path> [--out <sig>] [--force]  # Sign a release file offline
//!   latticeshield release verify --vk <file> --tag <tag> <path> [--sig <sig>]          # Check a release file
//!   latticeshield audit verify --slh-vk <file> --mldsa-vk <file> <log> [--expect-log-id <hex> --expect-seq <n> --expect-head <hex>]  # Check an audit log
//!   latticeshield vk-info <path>               # Show VK algorithm, size + SHA-384 fingerprint
//!   latticeshield vk-share --admin-addr ...    # Request one-time VK download URL via PQC admin channel
//!
//! `keygen` refuses to overwrite existing files unless `--force`.

mod audit;
mod release;

use clap::{Parser, Subcommand};
use colored::Colorize;
use std::path::{Path, PathBuf};

use latticeshield_audit::{Checkpoint, ExpectedCheckpoint};
use latticeshield_crypto::channel::{EncryptedChannel, FrameError, FrameResult};
use latticeshield_crypto::handshake_v2::{ClientConfig, HandshakeError};
use latticeshield_crypto::suite::{suites_for_algorithm, SignatureAlgorithm};
use latticeshield_crypto::transport::{self, TransportError};
use latticeshield_crypto::wire::{ErrorFrame, ErrorReason, MessageType};
use rand_core::{OsRng, RngCore};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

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
    /// Sign a release file offline, or verify its signature
    Release {
        #[command(subcommand)]
        action: ReleaseAction,
    },
    /// Check a tamper-evident audit log
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// Show algorithm, raw size and SHA-384 fingerprint of a verifying key file
    VkInfo {
        /// Path to a .vk file (server.vk, client.vk, admin.vk, release.vk, audit-mldsa.vk
        /// or audit-slh.vk)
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
        /// Overwrite existing files (the previous key is lost)
        #[arg(long)]
        force: bool,
    },
    /// Generate client keypair — client.sk (0600) + client.vk (0644)
    Client {
        /// Directory to write keys into (created if absent)
        #[arg(default_value = "./keys")]
        dir: PathBuf,
        /// Signature algorithm of the key pair
        #[arg(long, default_value = "ml-dsa-87", value_parser = latticeshield_bridge::identity::algorithm_value_parser())]
        algorithm: SignatureAlgorithm,
        /// Overwrite existing files (the previous key is lost)
        #[arg(long)]
        force: bool,
    },
    /// Generate self-signed TLS certificate — tls.crt (0644) + tls.key (0600)
    Tls {
        /// Directory to write cert+key into (created if absent)
        #[arg(default_value = "./keys")]
        dir: PathBuf,
        /// Overwrite existing files (the previous key is lost)
        #[arg(long)]
        force: bool,
    },
    /// Generate the ML-DSA-87 keypair that signs releases — release.sk (0600) + release.vk (0644).
    /// Run it on an offline machine and keep release.sk there
    Release {
        /// Directory to write keys into (created if absent)
        #[arg(default_value = "./keys")]
        dir: PathBuf,
        /// Overwrite existing files (the previous key is lost)
        #[arg(long)]
        force: bool,
    },
    /// Generate the two keypairs that sign an audit log — audit-slh.sk and audit-mldsa.sk
    /// (0600) + audit-slh.vk and audit-mldsa.vk (0644), SLH-DSA-SHA2-256s and ML-DSA-87
    Audit {
        /// Directory to write keys into (created if absent)
        #[arg(default_value = "./keys")]
        dir: PathBuf,
        /// Overwrite existing files (the previous key is lost)
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum AuditAction {
    /// Check every line and every signed checkpoint of an audit log; exits 0 only when the
    /// log is valid and signed. It only reads, and it works while another
    /// process is writing the log.
    ///
    /// A log cut right after a line, or replaced by an older copy, looks valid on its own.
    /// To detect that, give a checkpoint you keep outside this host, with the three
    /// --expect-* options.
    Verify {
        /// SLH-DSA verifying key of the log (audit-slh.vk)
        #[arg(long, value_name = "FILE")]
        slh_vk: PathBuf,
        /// ML-DSA-87 verifying key of the log (audit-mldsa.vk)
        #[arg(long, value_name = "FILE")]
        mldsa_vk: PathBuf,
        /// Audit log to check
        log: PathBuf,
        /// Log id the log must have (32 hex digits)
        #[arg(long, value_name = "HEX", value_parser = audit::parse_hex::<16>, requires_all = ["expect_seq", "expect_head"])]
        expect_log_id: Option<[u8; 16]>,
        /// Line number where the log must have a checkpoint (2 or later)
        #[arg(long, value_name = "N", value_parser = audit::parse_checkpoint_line, requires_all = ["expect_log_id", "expect_head"])]
        expect_seq: Option<u64>,
        /// Head that checkpoint must have (96 hex digits)
        #[arg(long, value_name = "HEX", value_parser = audit::parse_hex::<48>, requires_all = ["expect_log_id", "expect_seq"])]
        expect_head: Option<[u8; 48]>,
    },
}

#[derive(Subcommand)]
enum ReleaseAction {
    /// Sign the exact bytes of a file (at most 16 MiB) for one release tag with an
    /// ML-DSA-87 release key
    Sign {
        /// Release signing key (release.sk)
        #[arg(long)]
        sk: PathBuf,
        /// File to sign, such as checksums.txt
        path: PathBuf,
        /// Release tag the signature is valid for, such as v0.5.0 (1 to 64 characters of
        /// A-Z, a-z, 0-9 and . _ + -, not starting with -)
        #[arg(long)]
        tag: String,
        /// Signature file to write [default: <PATH>.sig]
        #[arg(long)]
        out: Option<PathBuf>,
        /// Overwrite an existing signature file (never a key file or the signed file)
        #[arg(long)]
        force: bool,
    },
    /// Verify the signature of a release file; exits 0 only when it is valid for that tag.
    /// Compare the fingerprint it prints with the one the maintainer published
    Verify {
        /// Release verifying key (release.vk)
        #[arg(long)]
        vk: PathBuf,
        /// Signed file, such as checksums.txt (at most 16 MiB)
        path: PathBuf,
        /// Release tag you expect, such as v0.5.0; a signature for another release is refused
        #[arg(long)]
        tag: String,
        /// Signature file to read [default: <PATH>.sig]
        #[arg(long)]
        sig: Option<PathBuf>,
    },
}

/// Called before generating anything: fails when one of `names` already exists in
/// `dir`, unless `force`, so no command destroys a key or a signature by accident.
fn refuse_overwrite<P: AsRef<Path>, const N: usize>(
    dir: &Path,
    names: [P; N],
    force: bool,
) -> anyhow::Result<()> {
    let existing: Vec<_> = names
        .iter()
        .map(|n| dir.join(n))
        // symlink_metadata: a dangling symlink also counts as existing.
        .filter(|p| p.symlink_metadata().is_ok())
        .map(|p| p.display().to_string())
        .collect();
    if !force && !existing.is_empty() {
        anyhow::bail!(
            "refusing to overwrite {}; nothing was written (use --force to overwrite)",
            existing.join(", ")
        );
    }
    Ok(())
}

/// Output of `vk-info`, for both kinds of key file.
fn print_vk_info(path: &Path, algorithm: &str, len: usize, fingerprint: &str) {
    println!("File:        {}", path.display());
    println!("Algorithm:   {algorithm}");
    println!("Size:        {len} bytes (raw verifying key)");
    println!("Fingerprint: SHA-384:{fingerprint}");
}

// ── PQC admin channel client ─────────────────────────────────────────────────

const ADMIN_TIMEOUT_SECS: u64 = 10;

const ADMIN_MAX_FRAME: usize = 64 * 1024;

const REJECTED_ADMIN_KEY: &str = "the bridge rejected the admin key (--admin-sk)\n\
     hint: the bridge accepts only the admin key whose .vk is configured as [admin].control_plane_vk_path";

/// `alg` is the algorithm of `--bridge-vk`, which fixes the offered suites.
fn handshake_error(e: TransportError, alg: SignatureAlgorithm) -> anyhow::Error {
    match e {
        TransportError::PeerReported(
            ErrorReason::AuthenticationFailed | ErrorReason::ClientAuthRequired,
        ) => anyhow::anyhow!("admin handshake failed: {REJECTED_ADMIN_KEY}"),
        TransportError::PeerReported(r @ ErrorReason::NoAcceptableSuite) => {
            let suites: Vec<_> = suites_for_algorithm(alg)
                .iter()
                .map(|s| s.to_string())
                .collect();
            anyhow::anyhow!(
                "admin handshake failed: the bridge reported {r:?}: {r}\n\
                 hint: compare the algorithm of --bridge-vk ({alg}, suite {}) with [crypto].allowed_suites on the bridge",
                suites.join(", ")
            )
        }
        TransportError::PeerReported(r) => {
            anyhow::anyhow!("admin handshake failed: the bridge reported {r:?}: {r}")
        }
        TransportError::Handshake(HandshakeError::ServerAuthenticationFailed) => {
            anyhow::anyhow!("bridge authentication failed — is --bridge-vk correct?")
        }
        e => anyhow::anyhow!("admin handshake failed: {e}"),
    }
}

/// A failure after the handshake without a reason from the bridge. The bridge
/// checks the admin key after the client's handshake returned, so a refused key
/// can also look like this.
fn unexplained(what: &str, e: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!(
        "{what}: {e}\n\
         hint: this is a connection or protocol failure; it may also mean a rejected admin key (--admin-sk), see the bridge log"
    )
}

/// Reads the first frame after the handshake. Only here an error frame may come
/// instead of a record: the bridge refused the handshake's last messages.
async fn read_first_frame(
    channel: &mut EncryptedChannel,
    stream: &mut TcpStream,
    alg: SignatureAlgorithm,
) -> anyhow::Result<FrameResult> {
    const WHAT: &str = "reading response frame";
    let mut first = [0u8; 1];
    stream
        .read_exact(&mut first)
        .await
        .map_err(|e| unexplained(WHAT, FrameError::Io(e)))?;
    let mut stream = (&first[..]).chain(stream);
    if first[0] == MessageType::Error.wire_id() {
        let frame = transport::read_handshake_frame(&mut stream)
            .await
            .map_err(|e| unexplained(WHAT, e))?;
        let reason = ErrorFrame::decode(&frame)
            .map_err(|e| unexplained(WHAT, e))?
            .reason;
        return Err(handshake_error(TransportError::PeerReported(reason), alg));
    }
    channel
        .read_frame(&mut stream)
        .await
        .map_err(|e| unexplained(WHAT, e))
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
        run_admin_command(admin_addr, &config, alg),
    )
    .await
    .map_err(|_| {
        anyhow::anyhow!(
            "admin channel timed out after {ADMIN_TIMEOUT_SECS}s — is {admin_addr} reachable?"
        )
    })?
}

async fn run_admin_command(
    admin_addr: &str,
    config: &ClientConfig,
    alg: SignatureAlgorithm,
) -> anyhow::Result<()> {
    use anyhow::Context;

    // TCP connect — set_nodelay prevents Nagle from batching small handshake writes
    let mut stream = TcpStream::connect(admin_addr)
        .await
        .with_context(|| format!("connecting to admin channel at {admin_addr}"))?;
    stream.set_nodelay(true).context("set_nodelay")?;

    let mut channel = transport::client_handshake(&mut stream, config, &mut OsRng, ADMIN_MAX_FRAME)
        .await
        .map_err(|e| handshake_error(e, alg))?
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
    let written = channel.write_frame(&mut stream, &cmd).await;
    // Read even after a failed write: a bridge that refused the admin key closes
    // the connection, and its error frame may still be waiting.
    let mut frame = read_first_frame(&mut channel, &mut stream, alg).await?;
    written.map_err(|e| unexplained("writing command frame", e))?;

    // Read the answer; a rotation started by the bridge is answered once.
    // Any read or write error ends the command (the connection is dropped).
    let resp_bytes = loop {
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
            FrameResult::End => {
                return Err(unexplained(
                    "reading response frame",
                    "invalid frame: unexpected END record",
                ));
            }
        }
        frame = channel
            .read_frame(&mut stream)
            .await
            .map_err(|e| anyhow::anyhow!("reading response frame: {e}"))?;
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
    println!("  keygen release <dir>   Generate the offline release signing key (ML-DSA-87)");
    println!(
        "  keygen audit <dir>     Generate the audit log signing keys (SLH-DSA and ML-DSA-87)"
    );
    println!("                         keygen refuses to overwrite existing files unless --force");
    println!("  release sign <path>    Sign a release file offline (--sk release.sk --tag <tag>)");
    println!("  release verify <path>  Verify a release file (--vk release.vk --tag <tag>)");
    println!("  audit verify <log>     Check an audit log (--slh-vk audit-slh.vk --mldsa-vk audit-mldsa.vk)");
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
            KeygenTarget::Server {
                dir,
                algorithm,
                force,
            } => {
                refuse_overwrite(&dir, ["server.sk", "server.vk"], force)?;
                latticeshield_bridge::identity::ServerIdentity::generate_and_save(&dir, algorithm)
            }
            KeygenTarget::Client {
                dir,
                algorithm,
                force,
            } => {
                refuse_overwrite(&dir, ["client.sk", "client.vk"], force)?;
                latticeshield_client::identity::ClientIdentity::generate_and_save(&dir, algorithm)
            }
            KeygenTarget::Tls { dir, force } => {
                refuse_overwrite(&dir, ["tls.crt", "tls.key"], force)?;
                latticeshield_bridge::tls::generate_self_signed(&dir)
            }
            KeygenTarget::Release { dir, force } => {
                refuse_overwrite(&dir, ["release.sk", "release.vk"], force)?;
                release::keygen(&dir)
            }
            KeygenTarget::Audit { dir, force } => {
                refuse_overwrite(&dir, audit::KEY_FILES, force)?;
                audit::keygen(&dir)
            }
        },
        Some(Commands::Release { action }) => match action {
            ReleaseAction::Sign {
                sk,
                path,
                tag,
                out,
                force,
            } => release::sign(&sk, &path, &tag, out, force),
            ReleaseAction::Verify { vk, path, tag, sig } => release::verify(&vk, &path, &tag, sig),
        },
        Some(Commands::Audit { action }) => {
            match action {
                AuditAction::Verify {
                    slh_vk,
                    mldsa_vk,
                    log,
                    expect_log_id,
                    expect_seq,
                    expect_head,
                } => {
                    // clap accepts the three only together.
                    let expected = expect_log_id.zip(expect_seq).zip(expect_head).map(
                        |((log_id, seq), head)| ExpectedCheckpoint {
                            log_id,
                            checkpoint: Checkpoint { seq, head },
                        },
                    );
                    audit::verify(&slh_vk, &mldsa_vk, &log, expected.as_ref())
                }
            }
        }
        Some(Commands::VkInfo { path }) => {
            if let Some(result) = audit::vk_info(&path) {
                return result;
            }
            let vk = latticeshield_client::identity::load_any_verifying_key(&path)?;
            let fp = latticeshield_client::identity::fingerprint(&vk);
            print_vk_info(&path, &vk.algorithm().to_string(), vk.as_bytes().len(), &fp);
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

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use latticeshield_crypto::handshake_v2::ServerConfig;
    use latticeshield_crypto::sig;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    /// An END instead of the answer fails the command as an unknown frame type does.
    #[tokio::test]
    async fn end_record_fails_the_command_like_an_unknown_frame_type() {
        const LIMIT: std::time::Duration = std::time::Duration::from_secs(20);
        let alg = SignatureAlgorithm::MlDsa87;
        for (end, cause) in [
            (true, "invalid frame: unexpected END record"),
            (false, "invalid frame: unknown frame type: 0x05"),
        ] {
            let (bridge_sk, bridge_vk) = sig::generate(alg, &mut OsRng);
            let (admin_sk, admin_vk) = sig::generate(alg, &mut OsRng);
            let suites = suites_for_algorithm(alg);
            let server =
                ServerConfig::new(suites.clone(), bridge_sk, Some(vec![admin_vk])).unwrap();
            let config = ClientConfig::new(suites, bridge_vk, Some(admin_sk)).unwrap();

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let mock = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut channel =
                    transport::server_handshake(&mut s, &server, &mut OsRng, ADMIN_MAX_FRAME)
                        .await
                        .unwrap()
                        .channel;
                channel.read_frame(&mut s).await.unwrap();
                if end {
                    channel.send_end(&mut s).await.unwrap();
                } else {
                    s.write_all(&[0x05]).await.unwrap();
                }
                // Open until the command drops its connection.
                let _ = s.read(&mut [0u8; 1]).await;
            });
            let run = run_admin_command(&addr, &config, alg);
            let e = tokio::time::timeout(LIMIT, run).await.unwrap().unwrap_err();
            let want = unexplained("reading response frame", cause);
            assert_eq!(e.to_string(), want.to_string());
            tokio::time::timeout(LIMIT, mock).await.unwrap().unwrap();
        }
    }
}
