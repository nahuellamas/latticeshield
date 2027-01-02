use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use latticeshield_bridge::{
    config::ValidConfig,
    identity::{ClientVerifyingIdentity, ServerIdentity},
    metrics::MetricsState,
    session::{self, SessionContext},
};
use latticeshield_client::{
    client_session::ReconnectEvent,
    config::{PoolConfig, ReconnectConfig, ValidClientConfig},
    identity::{load_handshake_config, ClientIdentity},
    pool::ConnectionPool,
};
use latticeshield_crypto::handshake_v2::{ClientConfig, ServerConfig};
use latticeshield_crypto::suite::{SignatureAlgorithm, SuiteId, DEFAULT_ALLOWED_SUITES};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

// ── BridgeKill ─────────────────────────────────────────────────────────────────

/// Handle that can abort bridge session tasks, simulating a mid-session crash.
#[derive(Clone)]
pub struct BridgeKill {
    session_handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl BridgeKill {
    pub fn new() -> Self {
        Self {
            session_handles: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn push(&self, handle: JoinHandle<()>) {
        let mut handles = self
            .session_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        handles.push(handle);
    }

    /// Abort every registered bridge session task. Returns the count of tasks aborted.
    pub fn kill_all(&self) -> usize {
        let mut handles = self
            .session_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let count = handles.len();
        for h in handles.drain(..) {
            h.abort();
        }
        count
    }

    /// Wait until at least one session handle is registered, then abort it.
    /// Times out after 2 seconds.
    #[allow(dead_code)]
    pub async fn kill_next(&self) -> Result<()> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            {
                let mut handles = self
                    .session_handles
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !handles.is_empty() {
                    let h = handles.remove(0);
                    h.abort();
                    return Ok(());
                }
            }
            if tokio::time::Instant::now() >= deadline {
                anyhow::bail!("kill_next: timed out waiting for a session handle");
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }
}

// ── StackHandles ───────────────────────────────────────────────────────────────

/// Handles returned by `spawn_stack`.
pub struct StackHandles {
    /// The address on which the client proxy is listening. Tests connect here.
    pub client_addr: SocketAddr,
    /// Kill handle for simulating a bridge crash.
    pub bridge_kill: BridgeKill,
    // Public so tests can explicitly abort listener tasks.
    pub bridge_listener_task: JoinHandle<()>,
    pub client_listener_task: JoinHandle<()>,
    pub pool_warmer_task: JoinHandle<()>,
    /// Connections accepted by the bridge listener.
    pub bridge_accepted: Arc<AtomicUsize>,
    /// Error of every bridge session that returned one (`{:#}` form).
    pub bridge_errors: mpsc::UnboundedReceiver<String>,
    /// Address the bridge listens on (stable across `restart_bridge`).
    pub bridge_addr: SocketAddr,
    /// Metrics shared by every bridge session of the stack.
    pub bridge_metrics: Arc<MetricsState>,
    bridge: BridgeParts,
}

impl StackHandles {
    /// Aborts every task of the stack (listeners, sessions, pool warmer).
    pub fn shutdown(&self) {
        self.bridge_kill.kill_all();
        self.bridge_listener_task.abort();
        self.client_listener_task.abort();
        self.pool_warmer_task.abort();
    }

    /// Stops the bridge side: aborts its sessions and its listener and waits
    /// until the listener is gone, so its address is free again.
    pub async fn stop_bridge(&mut self) {
        self.bridge_listener_task.abort();
        let _ = (&mut self.bridge_listener_task).await;
        self.bridge_kill.kill_all();
    }

    /// Starts the bridge side again on `bridge_addr`, with the same keys and config.
    pub async fn restart_bridge(&mut self) -> Result<()> {
        let listener = TcpListener::bind(self.bridge_addr).await?;
        self.bridge_listener_task = spawn_bridge_listener(listener, self.bridge.clone());
        Ok(())
    }
}

/// What the bridge accept loop needs; kept so the bridge can be restarted.
#[derive(Clone)]
struct BridgeParts {
    handshake: Arc<ServerConfig>,
    config: ValidConfig,
    kill: BridgeKill,
    accepted: Arc<AtomicUsize>,
    errors_tx: mpsc::UnboundedSender<String>,
    metrics: Arc<MetricsState>,
}

fn spawn_bridge_listener(listener: TcpListener, parts: BridgeParts) -> JoinHandle<()> {
    tokio::spawn(async move {
        let (rotate_tx, _rotate_rx) = watch::channel(0u64);
        let rotate_tx = Arc::new(rotate_tx);
        // Kept alive for the lifetime of the bridge listener.
        let (_shutdown_tx, shutdown_rx) = watch::channel(());

        loop {
            let Ok((socket, peer)) = listener.accept().await else {
                break;
            };
            parts.accepted.fetch_add(1, Ordering::SeqCst);

            let ctx = SessionContext {
                handshake: Arc::clone(&parts.handshake),
                listener: "tcp",
                half_close: true,
                drain_stall_limit: session::DRAIN_STALL_LIMIT,
                metrics_state: Arc::clone(&parts.metrics),
                rotate_tx: Arc::clone(&rotate_tx),
            };
            let cfg = parts.config.clone();
            let sess_shutdown = shutdown_rx.clone();
            let errors_tx = parts.errors_tx.clone();

            let handle = tokio::spawn(async move {
                if let Err(e) = session::handle(socket, peer, ctx, cfg, sess_shutdown).await {
                    let _ = errors_tx.send(format!("{e:#}"));
                }
            });

            parts.kill.push(handle);
        }
    })
}

// ── StackOptions ───────────────────────────────────────────────────────────────

/// Client authentication set-up of a stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAuth {
    /// The bridge does not require client authentication; the client has no key.
    Off,
    /// The bridge requires it and accepts the client's key (`client/client.vk`).
    Accepted,
    /// The bridge requires it and accepts only another key
    /// (`registered/client.vk`), not the client's (`client/client.vk`).
    NotAccepted,
}

/// How the keys and suites of a stack are configured.
#[derive(Clone, Debug)]
pub struct StackOptions {
    /// Bridge `[crypto].allowed_suites`.
    pub bridge_suites: Vec<SuiteId>,
    /// Algorithm of the bridge key `server.sk` / `server.vk`.
    pub bridge_key: SignatureAlgorithm,
    /// Client `[client].suites`.
    pub client_suites: Vec<SuiteId>,
    /// `None`: the client pins the bridge's `server.vk`. `Some(alg)`: it pins
    /// another bridge key of `alg` (`other/server.vk`).
    pub client_pins_other_key: Option<SignatureAlgorithm>,
    pub client_auth: ClientAuth,
    pub reconnect: ReconnectConfig,
    /// `Some(interval)`: bridge key rotation enabled at that interval.
    pub key_rotation_interval: Option<std::time::Duration>,
    /// `Some(addr)`: the client connects there instead of to the bridge (a test proxy).
    pub client_connects_to: Option<SocketAddr>,
    /// `Some(secs)`: that side's `half_close_idle_timeout_secs`, instead of the default.
    pub bridge_idle_secs: Option<u64>,
    pub client_idle_secs: Option<u64>,
}

impl Default for StackOptions {
    /// The deployment defaults: suite `p384-mlkem1024`, ML-DSA-87 keys.
    fn default() -> Self {
        Self {
            bridge_suites: DEFAULT_ALLOWED_SUITES.to_vec(),
            bridge_key: SignatureAlgorithm::MlDsa87,
            client_suites: DEFAULT_ALLOWED_SUITES.to_vec(),
            client_pins_other_key: None,
            client_auth: ClientAuth::Off,
            reconnect: ReconnectConfig::default(),
            key_rotation_interval: None,
            client_connects_to: None,
            bridge_idle_secs: None,
            client_idle_secs: None,
        }
    }
}

// ── spawn_stack ────────────────────────────────────────────────────────────────

/// Spawns a full PQC stack in-process:
///
/// ```text
/// test client → [client_listener:0] → PQC v2 → [bridge_listener:0] → [backend_addr]
/// ```
///
/// All listeners bind to `127.0.0.1:0` (OS-assigned ports). Keys are written as
/// v2 key files into a temporary directory (removed on return) and loaded back.
/// The returned `StackHandles.client_addr` is where tests should connect.
pub async fn spawn_stack(backend_addr: SocketAddr) -> Result<StackHandles> {
    let key_dir = TempKeyDir::new()?;
    spawn_stack_with_key_dir(backend_addr, key_dir.path()).await
}

/// Like `spawn_stack`, but writes the v2 key files into `key_dir` and leaves
/// them there so the caller can inspect them.
pub async fn spawn_stack_with_key_dir(
    backend_addr: SocketAddr,
    key_dir: &Path,
) -> Result<StackHandles> {
    spawn(backend_addr, &StackOptions::default(), key_dir, None).await
}

/// Spawns a full PQC stack with reconnect support enabled.
///
/// Returns `(StackHandles, Receiver<ReconnectEvent>)`. The receiver emits events
/// whenever the client reconnects to or exhausts the bridge.
pub async fn spawn_stack_with_reconnect(
    backend_addr: SocketAddr,
    reconnect_cfg: ReconnectConfig,
) -> Result<(StackHandles, mpsc::Receiver<ReconnectEvent>)> {
    let key_dir = TempKeyDir::new()?;
    let opts = StackOptions {
        reconnect: reconnect_cfg,
        ..StackOptions::default()
    };
    spawn_stack_with_options(backend_addr, &opts, key_dir.path()).await
}

/// Spawns a stack configured by `opts`, with its key files in `key_dir`, and
/// reconnect events reported on the returned receiver.
pub async fn spawn_stack_with_options(
    backend_addr: SocketAddr,
    opts: &StackOptions,
    key_dir: &Path,
) -> Result<(StackHandles, mpsc::Receiver<ReconnectEvent>)> {
    let (reconnect_tx, reconnect_rx) = mpsc::channel::<ReconnectEvent>(32);
    let handles = spawn(backend_addr, opts, key_dir, Some(Arc::new(reconnect_tx))).await?;
    Ok((handles, reconnect_rx))
}

async fn spawn(
    backend_addr: SocketAddr,
    opts: &StackOptions,
    key_dir: &Path,
    reconnect_tx: Option<Arc<mpsc::Sender<ReconnectEvent>>>,
) -> Result<StackHandles> {
    // ── 1. Bridge listener (port 0) ──────────────────────────────────────────
    let bridge_listener = TcpListener::bind("127.0.0.1:0").await?;
    let bridge_addr = bridge_listener.local_addr()?;

    // ── 2. Client listener (port 0) ──────────────────────────────────────────
    let client_listener = TcpListener::bind("127.0.0.1:0").await?;
    let client_addr = client_listener.local_addr()?;

    // ── 3. v2 key files, written and loaded like a deployment ────────────────
    let mut bridge_config = ValidConfig::for_test(backend_addr.port());
    let tunnel_addr = opts.client_connects_to.unwrap_or(bridge_addr);
    let mut client_config = make_client_config(tunnel_addr, client_addr, opts.reconnect.clone());
    let (server_handshake, client_handshake) =
        write_and_load_stack_keys(key_dir, opts, &mut bridge_config, &mut client_config)?;

    if let Some(interval) = opts.key_rotation_interval {
        bridge_config.key_rotation_enabled = true;
        bridge_config.key_rotation_interval = interval;
    }
    if let Some(secs) = opts.bridge_idle_secs {
        bridge_config.half_close_idle_timeout_secs = secs;
    }
    if let Some(secs) = opts.client_idle_secs {
        client_config.half_close_idle_timeout_secs = secs;
    }

    // ── 4. Bridge accept loop ────────────────────────────────────────────────
    let bridge_kill = BridgeKill::new();
    let bridge_accepted = Arc::new(AtomicUsize::new(0));
    let (errors_tx, bridge_errors) = mpsc::unbounded_channel::<String>();
    let bridge_metrics = MetricsState::new();
    let bridge = BridgeParts {
        handshake: server_handshake,
        config: bridge_config,
        kill: bridge_kill.clone(),
        accepted: Arc::clone(&bridge_accepted),
        errors_tx,
        metrics: Arc::clone(&bridge_metrics),
    };
    let bridge_listener_task = spawn_bridge_listener(bridge_listener, bridge.clone());

    // ── 5. Client accept loop ────────────────────────────────────────────────
    let pool = Arc::new(ConnectionPool::new(tunnel_addr, client_config.pool.clone()));

    let pool_for_warmer = Arc::clone(&pool);
    let pool_warmer_task = tokio::spawn(async move { pool_for_warmer.warm_loop().await });

    let client_listener_task = tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = client_listener.accept().await else {
                break;
            };
            let cfg = client_config.clone();
            let handshake = Arc::clone(&client_handshake);
            let pool = Arc::clone(&pool);
            let tx = reconnect_tx.clone();
            tokio::spawn(async move {
                if let Err(e) = latticeshield_client::client_session::handle(
                    stream, peer, cfg, handshake, pool, tx,
                )
                .await
                {
                    tracing::debug!("client session error (expected on kill): {e}");
                }
            });
        }
    });

    // Small delay so both listeners are ready before tests proceed.
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    Ok(StackHandles {
        client_addr,
        bridge_kill,
        bridge_listener_task,
        client_listener_task,
        pool_warmer_task,
        bridge_accepted,
        bridge_errors,
        bridge_addr,
        bridge_metrics,
        bridge,
    })
}

fn make_client_config(
    bridge_addr: SocketAddr,
    listen_addr: SocketAddr,
    reconnect: ReconnectConfig,
) -> ValidClientConfig {
    ValidClientConfig {
        listen_addr,
        bridge_addr,
        server_vk_path: PathBuf::from("/dev/null"), // set by write_and_load_stack_keys
        client_sk_path: None,
        suites: DEFAULT_ALLOWED_SUITES.to_vec(),
        max_frame_size: 65536,
        half_close_idle_timeout_secs: 600,
        log_level: "error".to_string(),
        pool: PoolConfig {
            max_size: 4,
            idle_timeout_secs: 30,
            warm_size: 0, // no pre-warming in tests
            warm_interval_secs: 5,
        },
        reconnect,
    }
}

// ── Key files ──────────────────────────────────────────────────────────────────

/// Writes the key files `opts` needs into `dir`, points both configs at them
/// and loads them through the bridge and client startup functions.
fn write_and_load_stack_keys(
    dir: &Path,
    opts: &StackOptions,
    bridge: &mut ValidConfig,
    client: &mut ValidClientConfig,
) -> Result<(Arc<ServerConfig>, Arc<ClientConfig>)> {
    ServerIdentity::generate_and_save(dir, opts.bridge_key)?;
    bridge.signing_key_path = dir.join("server.sk");
    bridge.allowed_suites = opts.bridge_suites.clone();

    client.suites = opts.client_suites.clone();
    client.server_vk_path = match opts.client_pins_other_key {
        None => dir.join("server.vk"),
        Some(alg) => {
            ServerIdentity::generate_and_save(&dir.join("other"), alg)?;
            dir.join("other").join("server.vk")
        }
    };
    let pinned_alg =
        latticeshield_client::identity::load_verifying_key(&client.server_vk_path)?.algorithm();

    let accepted_dir = match opts.client_auth {
        ClientAuth::Off => None,
        ClientAuth::Accepted => Some(dir.join("client")),
        ClientAuth::NotAccepted => Some(dir.join("registered")),
    };
    if opts.client_auth != ClientAuth::Off {
        ClientIdentity::generate_and_save(&dir.join("client"), pinned_alg)?;
        client.client_sk_path = Some(dir.join("client").join("client.sk"));
    }
    if opts.client_auth == ClientAuth::NotAccepted {
        ClientIdentity::generate_and_save(&dir.join("registered"), pinned_alg)?;
    }
    let accepted = match accepted_dir {
        None => None,
        Some(d) => {
            let vk_path = d.join("client.vk");
            bridge.client_auth_enabled = true;
            bridge.client_vk_path = Some(vk_path.clone());
            Some(ClientVerifyingIdentity::load(&vk_path)?)
        }
    };

    let identity = ServerIdentity::load(&bridge.signing_key_path)?;
    let server = session::server_config(bridge, &identity, accepted.as_ref())?;
    let client_hs = load_handshake_config(
        &client.suites,
        &client.server_vk_path,
        client.client_sk_path.as_deref(),
    )?;
    Ok((Arc::new(server), Arc::new(client_hs)))
}

/// Generates the default server key pair (ML-DSA-87) as v2 key files in `dir`
/// and loads it back through the bridge and client startup functions, for the
/// default suite and no client authentication.
pub fn write_and_load_keys(dir: &Path) -> Result<(Arc<ServerConfig>, Arc<ClientConfig>)> {
    let mut bridge = ValidConfig::for_test(0);
    let mut client = make_client_config(
        "127.0.0.1:0".parse()?,
        "127.0.0.1:0".parse()?,
        ReconnectConfig::default(),
    );
    write_and_load_stack_keys(dir, &StackOptions::default(), &mut bridge, &mut client)
}

/// Fresh directory under the system temp dir, removed on drop.
pub struct TempKeyDir(PathBuf);

impl TempKeyDir {
    pub fn new() -> Result<Self> {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("ls-it-keys-{}-{nanos}-{n}", std::process::id()));
        std::fs::create_dir(&dir)?;
        Ok(Self(dir))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempKeyDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
