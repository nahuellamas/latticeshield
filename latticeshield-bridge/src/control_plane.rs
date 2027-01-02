//! Control-plane client, protocol v2 (`CONTROL_PLANE.md`).
//!
//! Registers the bridge and then sends heartbeats, whose answers may carry commands.
//! Nothing here is fatal: the proxy keeps serving whatever the control plane does.
//! An answer counts only after every check of [`messages`] passed; the HTTP status is
//! an unsigned hint that at most makes the bridge register again.

pub mod messages;

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use latticeshield_crypto::keyfile;
use latticeshield_crypto::sig::VerifyingKey;
use reqwest::{header, redirect, Client, StatusCode};
use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use tokio::sync::{mpsc, watch};
use tracing::{debug, error, info, warn};

use crate::config::ValidConfig;
use crate::identity::ServerIdentity;
use crate::metrics::MetricsState;
use messages::{
    Ack, AuditWitness, Command, CommandResult, Expected, HeartbeatRequest, Metrics, RegisterRequest,
};

/// Limit of one request, from connecting to the last byte of the answer.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const FIRST_BACKOFF: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// Command ids remembered, to run each command once.
const REMEMBERED_COMMANDS: usize = 256;

/// A verified command, for the task that runs it.
#[derive(Debug, PartialEq, Eq)]
pub enum BridgeCommand {
    Rotate,
}

/// Time as the client sees it. Tests replace it to run without waiting.
pub trait Clock: Send + Sync {
    /// Seconds since the Unix epoch.
    fn unix_secs(&self) -> u64;
    /// Seconds since the client started.
    fn uptime_secs(&self) -> u64;
    /// Waits between two requests.
    fn sleep(&self, d: Duration) -> impl Future<Output = ()> + Send;
    /// Ends when the request in flight has taken too long.
    fn request_timeout(&self) -> impl Future<Output = ()> + Send;
}

pub struct SystemClock(Instant);

impl SystemClock {
    pub fn start() -> Self {
        Self(Instant::now())
    }
}

impl Clock for SystemClock {
    fn unix_secs(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
    fn uptime_secs(&self) -> u64 {
        self.0.elapsed().as_secs()
    }
    fn sleep(&self, d: Duration) -> impl Future<Output = ()> + Send {
        tokio::time::sleep(d)
    }
    fn request_timeout(&self) -> impl Future<Output = ()> + Send {
        tokio::time::sleep(REQUEST_TIMEOUT)
    }
}

/// What the client works with.
pub struct ControlPlane {
    pub config: ValidConfig,
    pub metrics: Arc<MetricsState>,
    pub identity: Arc<ServerIdentity>,
    /// The pinned cloud key, loaded at startup (mandatory with the control plane).
    pub cloud_vk: Arc<VerifyingKey>,
    /// Latest signed checkpoint of the audit log. Each heartbeat carries the value the
    /// channel holds at that moment; `None`, here or in the channel, is sent as `null`.
    /// Whoever writes the log sends every new checkpoint into the channel.
    pub audit: Option<watch::Receiver<Option<AuditWitness>>>,
    /// Receives each verified command once. An ack `done` means it was handed over here.
    pub commands: mpsc::Sender<BridgeCommand>,
}

/// Runs the client until `shutdown_rx` changes (or its sender is dropped), which also
/// cancels a wait or a request in flight.
pub async fn run(
    control_plane: ControlPlane,
    clock: impl Clock,
    rng: impl rand_core::CryptoRngCore + Send + Sync,
    mut shutdown_rx: watch::Receiver<()>,
) {
    let http = match http_client(&control_plane.config.control_plane_endpoint) {
        Ok(client) => client,
        Err(e) => {
            error!("control plane not started: {e:#}");
            return;
        }
    };
    let mut agent = Agent {
        cloud_key: keyfile::fingerprint(&control_plane.cloud_vk),
        bridge_key: keyfile::fingerprint(&control_plane.identity.verifying_key),
        control_plane,
        http,
        clock,
        rng,
        backoff: FIRST_BACKOFF,
        acks: Vec::new(),
        known: VecDeque::new(),
    };
    tokio::select! {
        _ = agent.drive() => {}
        _ = shutdown_rx.changed() => info!("control plane: stopped by the shutdown signal"),
    }
}

/// Every hybrid key exchange of the rustls provider, in order of preference. It has none
/// with P-384 and ML-KEM-1024.
static HYBRID_GROUPS: [&dyn SupportedKxGroup; 2] = [
    aws_lc_rs::kx_group::X25519MLKEM768,
    aws_lc_rs::kx_group::SECP256R1MLKEM768,
];

/// `endpoint` was validated: `https`, or `http` to a loopback host.
fn http_client(endpoint: &str) -> anyhow::Result<Client> {
    let builder = Client::builder().redirect(redirect::Policy::none());
    let builder = if endpoint.starts_with("https://") {
        builder
            .https_only(true)
            .use_preconfigured_tls(tls_config()?)
    } else {
        // A proxy would carry the plain-text request off this host.
        builder.no_proxy()
    };
    Ok(builder.build()?)
}

/// TLS of this client only: what reqwest sets up by itself (the system's root
/// certificates, the standard verification of chain and host name, HTTP/1.1), except that
/// the key exchange must be hybrid. Those groups exist only in TLS 1.3.
fn tls_config() -> anyhow::Result<rustls::ClientConfig> {
    let system = rustls_native_certs::load_native_certs();
    let mut roots = rustls::RootCertStore::empty();
    // System stores may hold certificates rustls cannot use; the others still count.
    roots.add_parsable_certificates(system.certs);
    anyhow::ensure!(
        !roots.is_empty(),
        "no usable root certificate in the system's store {:?}",
        system.errors
    );
    if !system.errors.is_empty() {
        warn!(
            errors = ?system.errors,
            "control plane: part of the certificate store could not be loaded"
        );
    }
    let provider = CryptoProvider {
        kx_groups: HYBRID_GROUPS.to_vec(),
        ..aws_lc_rs::default_provider()
    };
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tls)
}

/// Names the likely cause when a server ends the TLS handshake because nothing the client
/// offers suits it: all the alert says is "handshake failure" or "protocol version".
fn explain_tls_refusal(e: reqwest::Error) -> anyhow::Error {
    use rustls::{AlertDescription, Error};
    let e = anyhow::Error::from(e);
    let refused = e.chain().any(|mut cause| {
        // An io::Error does not list the error it wraps as its source, and one may wrap
        // another.
        while let Some(wrapped) = cause
            .downcast_ref::<std::io::Error>()
            .and_then(|io| io.get_ref())
        {
            cause = wrapped;
        }
        matches!(
            cause.downcast_ref::<Error>(),
            Some(Error::AlertReceived(
                AlertDescription::HandshakeFailure | AlertDescription::ProtocolVersion
            ))
        )
    });
    if refused {
        return e.context(
            "TLS handshake refused: the server must support TLS 1.3 with a hybrid post-quantum \
             key exchange (X25519MLKEM768 or SecP256r1MLKEM768)",
        );
    }
    e
}

/// An HTTP status other than 2xx.
#[derive(Debug)]
struct HttpStatus(StatusCode);

impl fmt::Display for HttpStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the control plane answered HTTP {}", self.0)
    }
}

impl std::error::Error for HttpStatus {}

/// A registration the cloud confirmed.
struct Session {
    agent_id: String,
    /// Nonce of that registration.
    id: String,
}

struct Agent<C, R> {
    control_plane: ControlPlane,
    http: Client,
    cloud_key: String,
    bridge_key: String,
    clock: C,
    rng: R,
    /// Longest wait before the next registration.
    backoff: Duration,
    /// Results of the commands of the last verified answer, sent until the next one.
    acks: Vec<Ack>,
    /// Results of the last commands, oldest first.
    known: VecDeque<Ack>,
}

impl<C: Clock, R: rand_core::CryptoRngCore + Send + Sync> Agent<C, R> {
    /// Registers, sends heartbeats while the session lasts, and starts over, forever.
    async fn drive(&mut self) {
        loop {
            let reason = match self.register().await {
                Ok(session) => self.heartbeats(&session).await,
                Err(e) => e.context("registration failed"),
            };
            let wait = self.next_backoff();
            warn!(
                retry_in_ms = wait.as_millis() as u64,
                "control plane: {reason:#}; will register again"
            );
            self.clock.sleep(wait).await;
        }
    }

    /// A random wait in [d/2, d]; d starts at 5 s and doubles up to 300 s.
    fn next_backoff(&mut self) -> Duration {
        let max = self.backoff.as_millis() as u64;
        self.backoff = (self.backoff * 2).min(MAX_BACKOFF);
        let half = max / 2;
        Duration::from_millis(half + self.rng.next_u64() % (max - half + 1))
    }

    fn nonce(&mut self) -> String {
        let mut nonce = [0u8; 32];
        self.rng.fill_bytes(&mut nonce);
        messages::hex(&nonce)
    }

    async fn register(&mut self) -> anyhow::Result<Session> {
        let nonce = self.nonce();
        let now = self.clock.unix_secs();
        let config = &self.control_plane.config;
        let key = &self.control_plane.identity.signing_key;
        let suites: Vec<&str> = config
            .allowed_suites
            .iter()
            .filter(|s| s.params().signature == key.algorithm())
            .map(|s| s.config_name())
            .collect();
        let listeners: Vec<&str> = [
            ("tcp", true),
            ("tls", config.tls_enabled),
            ("quic", config.quic_enabled),
            ("ws", config.ws_enabled),
            ("admin", config.admin_enabled),
        ]
        .into_iter()
        .filter_map(|(name, enabled)| enabled.then_some(name))
        .collect();
        let request = RegisterRequest {
            cloud_key: &self.cloud_key,
            nonce: &nonce,
            ts: now,
            key: &self.control_plane.identity.verifying_key,
            name: &config.control_plane_agent_name,
            version: env!("CARGO_PKG_VERSION"),
            suites: &suites,
            listeners: &listeners,
            commands: &messages::COMMANDS,
        };
        let token = config.control_plane_install_token.as_deref();
        let body = messages::register_body(&request, token, key, &mut self.rng)?;
        let answer = self.post(messages::REGISTER_PATH, body).await?;
        let answer = messages::open_register_answer(
            &answer,
            &self.control_plane.cloud_vk,
            self.expected(&nonce),
        )?;
        info!(
            agent_id = %answer.agent_id,
            endpoint = %self.control_plane.config.control_plane_endpoint,
            clock_skew_secs = skew(answer.ts, now),
            "registered with control plane"
        );
        Ok(Session {
            agent_id: answer.agent_id,
            id: nonce,
        })
    }

    /// Sends heartbeats, one at a time, until the cloud answers 404; returns that reason.
    async fn heartbeats(&mut self, session: &Session) -> anyhow::Error {
        let mut seq = 0;
        loop {
            self.clock
                .sleep(self.control_plane.config.heartbeat_interval)
                .await;
            seq += 1;
            match self.heartbeat(session, seq).await {
                Ok(commands) => {
                    self.backoff = FIRST_BACKOFF;
                    self.acks = self.execute(commands).await;
                }
                Err(e) => match e.downcast_ref::<HttpStatus>() {
                    Some(HttpStatus(StatusCode::NOT_FOUND)) => {
                        return e.context("the control plane does not know this session")
                    }
                    _ => warn!(seq, "control plane: heartbeat failed (will retry): {e:#}"),
                },
            }
        }
    }

    /// One heartbeat; returns the commands of its verified answer.
    async fn heartbeat(&mut self, session: &Session, seq: u64) -> anyhow::Result<Vec<Command>> {
        let nonce = self.nonce();
        let now = self.clock.unix_secs();
        let counters = self.control_plane.metrics.snapshot();
        let request = HeartbeatRequest {
            cloud_key: &self.cloud_key,
            agent_id: &session.agent_id,
            session: &session.id,
            seq,
            nonce: &nonce,
            ts: now,
            uptime_secs: self.clock.uptime_secs(),
            version: env!("CARGO_PKG_VERSION"),
            metrics: Metrics {
                connections_active: counters.connections_active,
                connections_total: counters.connections_total,
                bytes_transmitted_total: counters.bytes_transmitted_total,
                channel_errors_total: counters.channel_errors_total,
            },
            acks: &self.acks,
            audit: self.control_plane.audit.as_ref().and_then(|a| *a.borrow()),
        };
        let key = &self.control_plane.identity.signing_key;
        let body = messages::heartbeat_body(&request, key, &mut self.rng)?;
        let answer = self.post(messages::HEARTBEAT_PATH, body).await?;
        let answer = messages::open_heartbeat_answer(
            &answer,
            &self.control_plane.cloud_vk,
            self.expected(&nonce),
            &session.agent_id,
        )?;
        debug!(
            seq,
            clock_skew_secs = skew(answer.ts, now),
            commands = answer.commands.len(),
            "control plane: heartbeat answered"
        );
        Ok(answer.commands)
    }

    fn expected<'a>(&'a self, nonce: &'a str) -> Expected<'a> {
        Expected {
            nonce,
            bridge_key: &self.bridge_key,
        }
    }

    /// Posts `body` and returns the body of a 2xx answer, read up to the size limit.
    async fn post(&self, path: &str, body: Vec<u8>) -> anyhow::Result<Vec<u8>> {
        let url = format!("{}{path}", self.control_plane.config.control_plane_endpoint);
        let exchange = async {
            let mut response = self
                .http
                .post(url)
                .header(header::CONTENT_TYPE, "application/json")
                .body(body)
                .send()
                .await
                .map_err(explain_tls_refusal)?;
            if !response.status().is_success() {
                return Err(HttpStatus(response.status()).into());
            }
            let mut answer = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                anyhow::ensure!(
                    answer.len() + chunk.len() <= messages::MAX_BODY_BYTES,
                    "the answer is larger than {} bytes",
                    messages::MAX_BODY_BYTES
                );
                answer.extend_from_slice(&chunk);
            }
            Ok(answer)
        };
        tokio::select! {
            result = exchange => result,
            _ = self.clock.request_timeout() => anyhow::bail!("no complete answer in time"),
        }
    }

    /// Runs each command whose id is new and returns one ack per id.
    async fn execute(&mut self, commands: Vec<Command>) -> Vec<Ack> {
        let mut acks: Vec<Ack> = Vec::new();
        for command in commands {
            let ack = match self.known.iter().find(|a| a.id == command.id) {
                Some(known) => known.clone(),
                None => {
                    let ack = Ack {
                        result: self.execute_one(&command).await,
                        id: command.id,
                    };
                    if self.known.len() == REMEMBERED_COMMANDS {
                        self.known.pop_front();
                    }
                    self.known.push_back(ack.clone());
                    ack
                }
            };
            if !acks.contains(&ack) {
                acks.push(ack);
            }
        }
        acks
    }

    async fn execute_one(&self, command: &Command) -> CommandResult {
        let (id, kind) = (&command.id, &command.kind);
        match kind.as_str() {
            "Rotate" if command.args.empty => {
                match self
                    .control_plane
                    .commands
                    .send(BridgeCommand::Rotate)
                    .await
                {
                    Ok(()) => CommandResult::Done,
                    Err(_) => {
                        warn!(%id, "control plane: command failed: nothing runs commands");
                        CommandResult::Failed
                    }
                }
            }
            "Rotate" => {
                warn!(%id, "control plane: command failed: Rotate takes no arguments");
                CommandResult::Failed
            }
            _ => {
                warn!(%id, ?kind, "control plane: command of an unsupported type");
                CommandResult::Unsupported
            }
        }
    }
}

/// Cloud clock minus bridge clock. Both are at most 2^53.
fn skew(cloud: u64, bridge: u64) -> i64 {
    cloud as i64 - bridge as i64
}

/// Load the cloud verifying key from a v2 (`LSK2`) verifying-key file.
pub fn load_cloud_vk(path: &std::path::Path) -> anyhow::Result<VerifyingKey> {
    Ok(keyfile::load_verifying_key(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use latticeshield_crypto::suite::SignatureAlgorithm;
    use tempfile::TempDir;

    #[test]
    fn load_cloud_vk_accepts_v2_and_refuses_raw_v1_file() {
        let dir = TempDir::new().unwrap();
        let vk = crate::identity::save_key_pair(dir.path(), "cloud", SignatureAlgorithm::MlDsa87)
            .unwrap();
        assert_eq!(load_cloud_vk(&dir.path().join("cloud.vk")).unwrap(), vk);
        let raw = dir.path().join("raw.vk");
        std::fs::write(&raw, [1u8; 1952]).unwrap();
        let err = format!("{:#}", load_cloud_vk(&raw).unwrap_err());
        assert!(err.contains("missing header"), "{err}");
        assert!(err.contains("raw.vk"), "{err}");
    }

    /// Fix 1: a configured key path that cannot be loaded is an error (the
    /// bridge refuses to start), never a silent "verification disabled".
    #[test]
    fn load_cloud_vk_refuses_missing_raw_and_wrong_kind() {
        let dir = TempDir::new().unwrap();
        crate::identity::save_key_pair(dir.path(), "cloud", SignatureAlgorithm::MlDsa65).unwrap();
        let raw = dir.path().join("raw.vk");
        std::fs::write(&raw, [1u8; 1952]).unwrap();
        for (p, reason) in [
            (dir.path().join("missing.vk"), "missing.vk"),
            (raw, "missing header"),
            (dir.path().join("cloud.sk"), "expected a Verifying key file"),
        ] {
            let err = format!("{:#}", load_cloud_vk(&p).unwrap_err());
            assert!(err.contains(reason), "{err}");
        }
    }
}
