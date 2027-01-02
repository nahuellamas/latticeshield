//! The real control-plane client against the reference cloud, over HTTP on loopback.
//!
//! The client's clock is replaced: each wait is reported to the test and ends when the
//! test says so, so nothing here depends on real time and every step is observed. The
//! client's random numbers come from a fixed seed.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use latticeshield_bridge::config::{Config, ValidConfig};
use latticeshield_bridge::control_plane::messages::AuditWitness;
use latticeshield_bridge::control_plane::{self, BridgeCommand, Clock, ControlPlane};
use latticeshield_bridge::identity::ServerIdentity;
use latticeshield_bridge::metrics::MetricsState;
use latticeshield_crypto::keyfile;
use latticeshield_crypto::sig::{self, SigningKey};
use latticeshield_crypto::suite::SignatureAlgorithm::{self, MlDsa65, MlDsa87};
use serde_json::{json, Value};
use tokio::sync::{mpsc, watch, Notify, Semaphore};
use tokio::task::JoinHandle;

mod reference_cloud;
use reference_cloud::{envelope, Cloud, Refusal, Reply, TestRng, HEARTBEAT, REGISTER};

const NOW: u64 = 1_800_000_000;
/// No backoff equals it: those are random, from a fixed seed.
const INTERVAL: Duration = Duration::from_millis(31_337);
const TOKEN: &str = "correct horse battery staple 0001";
/// Hang guard, not a measurement: every wait ends as soon as the step is done.
const HANG: Duration = Duration::from_secs(120);

// ── Harness ───────────────────────────────────────────────────────────────────

#[derive(Clone)]
struct TestClock(Arc<ClockState>);

struct ClockState {
    now: AtomicU64,
    sleeps: mpsc::UnboundedSender<Duration>,
    wake: Semaphore,
    give_up: Notify,
}

impl Clock for TestClock {
    fn unix_secs(&self) -> u64 {
        self.0.now.load(Ordering::SeqCst)
    }
    fn uptime_secs(&self) -> u64 {
        self.unix_secs() - NOW
    }
    async fn sleep(&self, d: Duration) {
        self.0.sleeps.send(d).unwrap();
        self.0.wake.acquire().await.unwrap().forget();
    }
    async fn request_timeout(&self) {
        self.0.give_up.notified().await;
    }
}

/// What the bridge logged on this thread, as an operator would read it.
struct Logs {
    text: Buffer,
    _installed: tracing::subscriber::DefaultGuard,
}

#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logs {
    fn capture() -> Self {
        let text = Buffer::default();
        let writer = text.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter("latticeshield_bridge=debug")
            .with_ansi(false)
            .without_time()
            .with_writer(move || writer.clone())
            .finish();
        Self {
            text,
            _installed: tracing::subscriber::set_default(subscriber),
        }
    }

    /// The lines logged since the last call.
    fn take(&self) -> String {
        String::from_utf8(std::mem::take(&mut *self.text.0.lock().unwrap())).unwrap()
    }
}

fn key(alg: SignatureAlgorithm, seed: u8) -> SigningKey {
    SigningKey::from_seed(alg, &[seed; 32]).unwrap()
}

fn cloud_key() -> SigningKey {
    key(MlDsa87, 0xC1)
}

struct Options {
    alg: SignatureAlgorithm,
    /// Seed of the bridge's key.
    seed: u8,
    /// Seed of its random numbers.
    rng: u64,
    pinned: SigningKey,
    token: Option<&'static str>,
    tune: fn(&mut Config),
}

impl Default for Options {
    fn default() -> Self {
        Self {
            alg: MlDsa65,
            seed: 1,
            rng: 1,
            pinned: cloud_key(),
            token: Some(TOKEN),
            tune: |_| {},
        }
    }
}

/// A configuration that went through the real validation.
fn config(endpoint: String, options: &Options) -> ValidConfig {
    let mut config = Config::default();
    config.auth.require_client_auth = false;
    config.crypto.allowed_suites = vec!["p384-mlkem1024".into(), "x25519-mlkem768".into()];
    config.control_plane.enabled = true;
    config.control_plane.endpoint = endpoint;
    config.control_plane.agent_name = "edge-01".into();
    config.control_plane.install_token = options.token.map(String::from);
    config.control_plane.cloud_vk_path = Some("cloud.vk".into());
    (options.tune)(&mut config);
    let mut config = config.validate().unwrap();
    config.heartbeat_interval = INTERVAL;
    config
}

/// The client under test, running.
struct Bridge {
    clock: TestClock,
    sleeps: mpsc::UnboundedReceiver<Duration>,
    commands: mpsc::Receiver<BridgeCommand>,
    audit: watch::Sender<Option<AuditWitness>>,
    metrics: Arc<MetricsState>,
    shutdown: watch::Sender<()>,
    task: JoinHandle<()>,
    fingerprint: String,
}

impl Bridge {
    async fn start(cloud: &Arc<Cloud>, options: Options) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let endpoint = format!("http://{}", cloud.serve().await);
        let config = config(endpoint, &options);
        let signing_key = key(options.alg, options.seed);
        let verifying_key = signing_key.verifying_key();
        let fingerprint = keyfile::fingerprint(&verifying_key);
        let (sleeps_tx, sleeps) = mpsc::unbounded_channel();
        let clock = TestClock(Arc::new(ClockState {
            now: AtomicU64::new(NOW),
            sleeps: sleeps_tx,
            wake: Semaphore::new(0),
            give_up: Notify::new(),
        }));
        let (commands_tx, commands) = mpsc::channel(1024);
        let (audit, audit_rx) = watch::channel(None);
        let (shutdown, shutdown_rx) = watch::channel(());
        let metrics = MetricsState::new();
        let task = tokio::spawn(control_plane::run(
            ControlPlane {
                config,
                metrics: Arc::clone(&metrics),
                identity: Arc::new(ServerIdentity {
                    signing_key,
                    verifying_key,
                }),
                cloud_vk: Arc::new(options.pinned.verifying_key()),
                audit: Some(audit_rx),
                commands: commands_tx,
            },
            clock.clone(),
            TestRng::new(options.rng),
            shutdown_rx,
        ));
        Self {
            clock,
            sleeps,
            commands,
            audit,
            metrics,
            shutdown,
            task,
            fingerprint,
        }
    }

    /// Waits until the client rests and returns for how long it wants to.
    async fn rest(&mut self) -> Duration {
        tokio::time::timeout(HANG, self.sleeps.recv())
            .await
            .expect("the client never rested")
            .expect("the client ended")
    }

    /// Ends the current rest; returns the next one, after one more request.
    async fn step(&mut self) -> Duration {
        self.clock.0.wake.add_permits(1);
        self.rest().await
    }

    /// Commands handed over for execution since the last call.
    fn executed(&mut self) -> usize {
        let mut n = 0;
        while let Ok(BridgeCommand::Rotate) = self.commands.try_recv() {
            n += 1;
        }
        n
    }

    /// Signals the shutdown and waits for the client to end.
    async fn stop(self) {
        self.shutdown.send(()).unwrap();
        tokio::time::timeout(HANG, self.task)
            .await
            .expect("the client ignored the shutdown")
            .unwrap();
    }
}

fn cloud() -> Arc<Cloud> {
    let cloud = Cloud::new(vec![cloud_key()], Some(NOW));
    cloud.add_token(TOKEN, true);
    cloud
}

/// A registered bridge, before its first heartbeat.
async fn registered(options: Options) -> (Arc<Cloud>, Bridge) {
    let cloud = cloud();
    let mut bridge = Bridge::start(&cloud, options).await;
    assert_eq!(bridge.rest().await, INTERVAL);
    (cloud, bridge)
}

/// `d` in [max/2, max], `max` in seconds.
fn is_backoff(d: Duration, max: u64) -> bool {
    (Duration::from_secs(max) / 2..=Duration::from_secs(max)).contains(&d)
}

/// Rewrites the payload as JSON; the field order changes, which no receiver looks at.
fn rewrite(reply: &mut Reply, f: impl FnOnce(&mut Value)) {
    let mut payload: Value = serde_json::from_str(&reply.payload).unwrap();
    f(&mut payload);
    reply.payload = payload.to_string();
}

fn rotate(id: u128) -> Value {
    json!({"id": format!("{id:032x}"), "type": "Rotate", "args": {}})
}

// ── The protocol as it should go ──────────────────────────────────────────────

#[tokio::test]
async fn happy_path_for_both_bridge_key_algorithms() {
    for (alg, suite, cloud_alg) in [
        (MlDsa65, "x25519-mlkem768", MlDsa65),
        (MlDsa87, "p384-mlkem1024", MlDsa87),
    ] {
        let logs = Logs::capture();
        let pinned = key(cloud_alg, 0xC1);
        let cloud_fingerprint = keyfile::fingerprint(&pinned.verifying_key());
        let cloud = Cloud::new(vec![key(cloud_alg, 0xC1)], Some(NOW - 7));
        cloud.add_token(TOKEN, true);
        let options = Options {
            alg,
            pinned,
            tune: |c| {
                c.admin.enabled = true;
                c.admin.control_plane_vk_path = Some("admin.vk".into());
                c.websocket.enabled = true;
                c.websocket.cert_path = Some("ws-cert".into());
                c.websocket.key_path = Some("ws-private".into());
            },
            ..Default::default()
        };
        let mut bridge = Bridge::start(&cloud, options).await;
        assert_eq!(bridge.rest().await, INTERVAL, "{}", logs.take());

        // The registration the cloud stored is the bridge's real state, and nothing else.
        let register = cloud.last();
        assert_eq!(
            (register.path.as_str(), register.verdict),
            (REGISTER, Ok(()))
        );
        let payload = register.payload();
        let session = payload["nonce"].as_str().unwrap().to_string();
        let vk = key(alg, 1).verifying_key();
        use base64::Engine as _;
        let expected = json!({
            "cloud_key": cloud_fingerprint,
            "nonce": session,
            "ts": NOW,
            "key": base64::engine::general_purpose::STANDARD
                .encode(keyfile::encode_verifying_key(&vk)),
            "name": "edge-01",
            "version": env!("CARGO_PKG_VERSION"),
            "suites": [suite],
            "listeners": ["tcp", "ws", "admin"],
            "commands": ["Rotate"],
        });
        assert_eq!(payload, expected);
        // The token is proved, never sent.
        assert!(!register.request.contains("battery"));
        let log = logs.take();
        assert!(log.contains("registered with control plane"), "{log}");
        assert!(log.contains("agent_id=agent-1"), "{log}");
        assert!(log.contains("clock_skew_secs=-7"), "{log}");

        // First heartbeat.
        bridge.metrics.connections_total.store(5, Ordering::SeqCst);
        bridge
            .metrics
            .bytes_transmitted_total
            .store(u64::MAX, Ordering::SeqCst);
        bridge.clock.0.now.store(NOW + 31, Ordering::SeqCst);
        cloud.queue("agent-1", 1, "Rotate", json!({}));
        assert_eq!(bridge.step().await, INTERVAL);
        let first = cloud.last().payload();
        let nonce = first["nonce"].as_str().unwrap().to_string();
        let expected = json!({
            "cloud_key": cloud_fingerprint,
            "agent_id": "agent-1",
            "session": session,
            "seq": 1,
            "nonce": nonce,
            "ts": NOW + 31,
            "uptime_secs": 31,
            "version": env!("CARGO_PKG_VERSION"),
            "metrics": {
                "connections_active": 0,
                "connections_total": 5,
                "bytes_transmitted_total": (1u64 << 53) - 1,
                "channel_errors_total": 0,
            },
            "acks": [],
            "audit": null,
        });
        assert_eq!(first, expected);
        assert_eq!(bridge.executed(), 1, "the command of the answer ran");

        // The next one acks it; the one after has nothing left to say.
        assert_eq!(bridge.step().await, INTERVAL);
        let second = cloud.last().payload();
        assert_eq!(second["seq"], 2);
        let done = json!([{"id": format!("{:032x}", 1), "result": "done"}]);
        assert_eq!(second["acks"], done);
        assert!(cloud.agent("agent-1").queue.is_empty());
        assert_eq!(bridge.step().await, INTERVAL);
        let third = cloud.last().payload();
        assert_eq!(
            (&third["seq"], &third["acks"], bridge.executed()),
            (&json!(3), &json!([]), 0)
        );

        // Every message was accepted, with its own nonce.
        let exchanges = cloud.exchanges();
        assert!(exchanges.iter().all(|e| e.verdict.is_ok()));
        let nonces: BTreeSet<String> = exchanges
            .iter()
            .map(|e| e.payload()["nonce"].to_string())
            .collect();
        assert_eq!(nonces.len(), 4);
        let log = logs.take();
        assert!(!log.contains("WARN"), "{log}");
        bridge.stop().await;
        assert!(logs.take().contains("stopped by the shutdown signal"));
    }
}

#[tokio::test]
async fn agent_name_with_escapes_and_non_ascii_survives() {
    let (cloud, bridge) = registered(Options {
        tune: |c| c.control_plane.agent_name = "ñandú \"7\"\n\\ 量子".into(),
        ..Default::default()
    })
    .await;
    let stored = cloud.agent("agent-1").registration.name;
    assert_eq!(stored, "ñandú \"7\"\n\\ 量子");
    bridge.stop().await;
}

/// The cloud holds two keys and answers with the one the bridge names.
#[tokio::test]
async fn a_cloud_with_two_keys_answers_with_the_pinned_one() {
    let old = || key(MlDsa65, 0xC0);
    let cloud = Cloud::new(vec![cloud_key(), old()], Some(NOW));
    cloud.add_token(TOKEN, false);
    for (seed, pinned) in [(1, cloud_key()), (2, old())] {
        let options = Options {
            seed,
            pinned,
            ..Default::default()
        };
        let mut bridge = Bridge::start(&cloud, options).await;
        assert_eq!(bridge.rest().await, INTERVAL);
        assert_eq!(bridge.step().await, INTERVAL);
        bridge.stop().await;
    }
    assert!(cloud.exchanges().iter().all(|e| e.verdict.is_ok()));
}

/// Each heartbeat carries the witness the channel holds at that moment. A log that goes
/// back or changes raises an alert at the cloud, which keeps both signed requests and
/// still answers.
#[tokio::test]
async fn audit_witness_is_reported_and_a_contradiction_is_kept_as_evidence() {
    let (cloud, mut bridge) = registered(Options::default()).await;
    let witness = |log: u8, seq, head: u8| AuditWitness {
        log_id: [log; 16],
        seq,
        head: [head; 48],
    };
    let mut alerts = Vec::new();
    for (sent, alert) in [
        (None, None),
        (Some(witness(1, 2, 0xA0)), None),
        (Some(witness(1, 9, 0xA1)), None),
        (Some(witness(1, 9, 0xA1)), None),
        (
            Some(witness(1, 9, 0xFF)),
            Some("the audit log was rewritten"),
        ),
        (Some(witness(1, 8, 0xA1)), Some("the audit log went back")),
        (Some(witness(2, 3, 0xB0)), Some("another audit log")),
        (Some(witness(1, 12, 0xA2)), None),
    ] {
        bridge.audit.send_replace(sent);
        assert_eq!(bridge.step().await, INTERVAL, "{sent:?}");
        let last = cloud.last();
        assert_eq!(last.verdict, Ok(()), "{sent:?}");
        let expected = sent.map_or(json!(null), |w| {
            json!({
                "log_id": reference_cloud::hex(&w.log_id),
                "seq": w.seq,
                "head": reference_cloud::hex(&w.head),
            })
        });
        assert_eq!(last.payload()["audit"], expected);
        alerts.extend(alert.map(|a| (a, last.request)));
        let raised = cloud.agent("agent-1").alerts;
        let raised: Vec<_> = raised.into_iter().map(|a| (a.reason, a.later)).collect();
        assert_eq!(raised, alerts, "{sent:?}");
    }
    for alert in cloud.agent("agent-1").alerts {
        assert!(alert.earlier.contains("signature"), "earlier request kept");
    }
    bridge.stop().await;
}

// ── Answers the bridge refuses ────────────────────────────────────────────────

const BAD_SIGNATURE: &str = "the signature does not verify with the pinned cloud key";
const OTHER_NONCE: &str = "the answer repeats another nonce";
const OTHER_BRIDGE: &str = "the answer is for the key of another bridge";
const BAD_AGENT_ID: &str = "the agent id is not 1 to 64 characters";

type Case = (&'static str, Box<dyn Fn(&mut Reply) + Send>, &'static str);

fn case(
    label: &'static str,
    f: impl Fn(&mut Reply) + Send + 'static,
    reason: &'static str,
) -> Case {
    (label, Box::new(f), reason)
}

/// Ways to spoil any answer: (label, how, what the bridge must log).
fn spoiled_answers(other_contexts: [&'static [u8]; 5]) -> Vec<Case> {
    let mut cases: Vec<Case> = other_contexts
        .into_iter()
        .map(|ctx| {
            case(
                "signed for another message type",
                move |r| r.context = ctx,
                BAD_SIGNATURE,
            )
        })
        .collect();
    let edit_signed = |from: &'static str, to: &'static str| {
        move |r: &mut Reply| {
            let sent = envelope(&r.payload, &r.signer, r.context, &mut TestRng::new(9));
            assert!(sent.contains(from), "{sent}");
            r.raw = Some(sent.replacen(from, to, 1));
        }
    };
    cases.extend([
        case(
            "signed by another key",
            |r| r.signer = Arc::new(key(MlDsa87, 0xEE)),
            BAD_SIGNATURE,
        ),
        case(
            "signed by a key of another algorithm",
            |r| r.signer = Arc::new(key(MlDsa65, 0xC1)),
            BAD_SIGNATURE,
        ),
        case(
            "whitespace added after signing",
            edit_signed(r#",\"nonce\""#, r#", \"nonce\""#),
            BAD_SIGNATURE,
        ),
        case(
            "signature that is not base64",
            edit_signed(r#""signature":""#, r#""signature":"!"#),
            BAD_SIGNATURE,
        ),
        case(
            "nonce with one bit flipped",
            |r| {
                rewrite(r, |p| {
                    let mut nonce = p["nonce"].as_str().unwrap().to_string().into_bytes();
                    let digit = char::from(nonce[63]).to_digit(16).unwrap() ^ 1;
                    nonce[63] = char::from_digit(digit, 16).unwrap() as u8;
                    p["nonce"] = json!(String::from_utf8(nonce).unwrap());
                })
            },
            OTHER_NONCE,
        ),
        case(
            "nonce in upper case",
            |r| {
                rewrite(r, |p| {
                    p["nonce"] = json!(p["nonce"].as_str().unwrap().to_uppercase())
                })
            },
            OTHER_NONCE,
        ),
        case(
            "key of another bridge",
            |r| {
                let other = keyfile::fingerprint(&key(MlDsa65, 2).verifying_key());
                rewrite(r, |p| p["bridge_key"] = json!(other))
            },
            OTHER_BRIDGE,
        ),
        case(
            "unknown field",
            |r| rewrite(r, |p| p["extra"] = json!(1)),
            "malformed signed payload: unknown field `extra`",
        ),
        case(
            "missing field",
            |r| rewrite(r, |p| drop(p.as_object_mut().unwrap().remove("ts"))),
            "malformed signed payload: missing field `ts`",
        ),
        case(
            "duplicate field",
            |r| r.payload.insert_str(1, r#""ts":1,"#),
            "malformed signed payload: duplicate field `ts`",
        ),
        case(
            "array instead of an object",
            |r| {
                let p: Value = serde_json::from_str(&r.payload).unwrap();
                let fields = ["agent_id", "bridge_key", "nonce", "ts", "commands"];
                let fields: Vec<&Value> = fields.iter().filter_map(|f| p.get(f)).collect();
                r.payload = serde_json::to_string(&fields).unwrap();
            },
            "malformed signed payload: invalid type: sequence, expected a JSON object",
        ),
        case(
            "integer of 2^53",
            |r| rewrite(r, |p| p["ts"] = json!(1u64 << 53)),
            "malformed signed payload: integer above 2^53-1",
        ),
        case(
            "null for a string",
            |r| rewrite(r, |p| p["agent_id"] = json!(null)),
            "malformed signed payload: invalid type: null",
        ),
        case(
            "two payloads",
            |r| r.payload.push_str("{}"),
            "malformed signed payload: trailing characters",
        ),
        case(
            "envelope with an unknown field",
            edit_signed("{", r#"{"enrolment":null,"#),
            "malformed envelope: unknown field `enrolment`",
        ),
        case(
            "envelope with a duplicate field",
            edit_signed("{", r#"{"signature":"","#),
            "malformed envelope: duplicate field `signature`",
        ),
        case(
            "envelope without a signature",
            |r| r.raw = Some(json!({"signed_payload": r.payload}).to_string()),
            "malformed envelope: missing field `signature`",
        ),
        case(
            "envelope as an array",
            |r| r.raw = Some(json!([r.payload, "AAAA"]).to_string()),
            "malformed envelope: invalid type: sequence, expected a JSON object",
        ),
        case(
            "unsigned payload",
            |r| r.raw = Some(r.payload.clone()),
            "malformed envelope: unknown field",
        ),
        case(
            "empty object",
            |r| r.raw = Some("{}".into()),
            "malformed envelope: missing field `signed_payload`",
        ),
        case(
            "no body",
            |r| r.raw = Some(String::new()),
            "malformed envelope: EOF",
        ),
        case(
            "line breaks in an unsigned field name",
            |r| r.raw = Some(json!({"x\n WARN forged line": 1}).to_string()),
            r"malformed envelope: unknown field `x\n WARN forged line`",
        ),
        case(
            "over 64 KiB, without Content-Length",
            |r| {
                // Valid in every other respect.
                let sent = envelope(&r.payload, &r.signer, r.context, &mut TestRng::new(9));
                r.raw = Some(sent + &" ".repeat(64 * 1024));
                r.chunked = true;
            },
            "the answer is larger than 65536 bytes",
        ),
        case(
            "over 64 KiB, with Content-Length",
            |r| {
                let sent = envelope(&r.payload, &r.signer, r.context, &mut TestRng::new(9));
                r.raw = Some(sent + &" ".repeat(64 * 1024));
            },
            "the answer is larger than 65536 bytes",
        ),
        case(
            "redirect with a valid body",
            |r| {
                r.status = 307;
                r.location = Some("/elsewhere".into());
            },
            "the control plane answered HTTP 307",
        ),
        case(
            "error status with a valid body",
            |r| r.status = 500,
            "the control plane answered HTTP 500",
        ),
    ]);
    cases
}

/// A spoiled answer to a registration: no session starts (no heartbeat is sent), the
/// reason is logged, and the next attempt, after a backoff, has a new nonce. An honest
/// answer then works.
#[tokio::test]
async fn a_spoiled_registration_answer_is_discarded_and_retried() {
    let logs = Logs::capture();
    let cloud = cloud();
    let mut cases = spoiled_answers([
        sig::CLOUD_COMMAND_CONTEXT,
        sig::BRIDGE_REGISTER_CONTEXT,
        sig::BRIDGE_HEARTBEAT_CONTEXT,
        sig::SERVER_HELLO_CONTEXT,
        b"",
    ]);
    for id in ["../x", "", "a b", "ñ"] {
        let f = move |r: &mut Reply| rewrite(r, |p| p["agent_id"] = json!(id));
        cases.push(case("bad agent id", f, BAD_AGENT_ID));
    }
    let too_long = |r: &mut Reply| rewrite(r, |p| p["agent_id"] = json!("x".repeat(65)));
    cases.push(case("agent id of 65 characters", too_long, BAD_AGENT_ID));
    let status = |r: &mut Reply| r.status = 404;
    cases.push(case(
        "404 is nothing special here",
        status,
        "the control plane answered HTTP 404",
    ));

    // The first attempt starts at once: hold it back with a plain failure.
    cloud.tamper(|_, r| r.status = 503);
    let mut bridge = Bridge::start(&cloud, Options::default()).await;
    let mut rest = bridge.rest().await;
    let mut nonces = BTreeSet::new();
    let attempts = cases.len() + 1;
    for (label, spoil, reason) in cases {
        logs.take();
        cloud.tamper(move |_, r| spoil(r));
        rest = bridge.step().await;
        assert_ne!(rest, INTERVAL, "{label}: a session started");
        let log = logs.take();
        let line = format!("WARN latticeshield_bridge::control_plane: control plane: registration failed: {reason}");
        assert!(log.contains(&line), "{label}: {log}");
        assert_eq!(log.lines().count(), 1, "{label}: {log}");
        let last = cloud.last();
        assert_eq!(
            (last.path.as_str(), last.verdict),
            (REGISTER, Ok(())),
            "{label}"
        );
        nonces.insert(last.payload()["nonce"].to_string());
    }
    assert!(is_backoff(rest, 300), "{rest:?}");
    assert_eq!(cloud.exchanges().len(), attempts, "one request per attempt");
    assert_eq!(nonces.len(), attempts - 1, "a fresh nonce per attempt");
    assert_eq!(bridge.executed(), 0);

    cloud.honest();
    assert_eq!(bridge.step().await, INTERVAL);
    assert_eq!(cloud.agents().len(), 1);
    bridge.stop().await;
}

/// A spoiled answer to a heartbeat that carries a `Rotate`: the command does not run and
/// is not acked, the reason is logged, and the next heartbeat goes out at the next
/// interval with the next `seq` and a new nonce. An honest answer then runs the command.
#[tokio::test]
async fn a_spoiled_heartbeat_answer_runs_nothing() {
    let logs = Logs::capture();
    let (cloud, mut bridge) = registered(Options::default()).await;
    cloud.queue("agent-1", 7, "Rotate", json!({}));
    let mut cases = spoiled_answers([
        sig::CLOUD_REGISTER_CONTEXT,
        sig::BRIDGE_REGISTER_CONTEXT,
        sig::BRIDGE_HEARTBEAT_CONTEXT,
        sig::SERVER_HELLO_CONTEXT,
        b"",
    ]);
    let commands = |label, commands: fn() -> Value, reason| {
        let f = move |r: &mut Reply| rewrite(r, |p| p["commands"] = commands());
        case(label, f, reason)
    };
    cases.extend([
        case(
            "another agent",
            |r| rewrite(r, |p| p["agent_id"] = json!("agent-2")),
            "the answer is for another agent",
        ),
        commands(
            "17 commands",
            || (0..17).map(rotate).collect(),
            "malformed signed payload: more than 16 commands",
        ),
        commands(
            "a command as an array",
            || json!([["0".repeat(32), "Rotate", {}]]),
            "malformed signed payload: invalid type: sequence, expected a JSON object",
        ),
        commands(
            "a good command and one without args",
            || json!([rotate(1), {"id": "0".repeat(32), "type": "Rotate"}]),
            "malformed signed payload: missing field `args`",
        ),
        commands(
            "args that are not an object",
            || json!([{"id": "0".repeat(32), "type": "Rotate", "args": []}]),
            "malformed signed payload: invalid type: sequence, expected a JSON object",
        ),
        commands(
            "a command with an unknown field",
            || json!([{"id": "0".repeat(32), "type": "Rotate", "args": {}, "at": 1}]),
            "malformed signed payload: unknown field `at`",
        ),
        commands(
            "a command id in upper case",
            || json!([{"id": "A".repeat(32), "type": "Rotate", "args": {}}]),
            "malformed signed payload: a command id is not 32 lowercase hex digits",
        ),
        commands(
            "a command type of 65 bytes",
            || json!([{"id": "0".repeat(32), "type": "x".repeat(65), "args": {}}]),
            "malformed signed payload: a command type is not 1 to 64 bytes",
        ),
        commands(
            "commands that are not a list",
            || json!(null),
            "malformed signed payload: invalid type: null",
        ),
    ]);
    for (status, reason) in [
        (400, "the control plane answered HTTP 400"),
        (401, "the control plane answered HTTP 401"),
        (403, "the control plane answered HTTP 403"),
        (409, "the control plane answered HTTP 409"),
        (421, "the control plane answered HTTP 421"),
    ] {
        let f = move |r: &mut Reply| r.status = status;
        cases.push(case("only a 404 ends the session", f, reason));
    }

    let mut nonces = BTreeSet::new();
    let attempts = cases.len();
    for (i, (label, spoil, reason)) in cases.into_iter().enumerate() {
        logs.take();
        cloud.tamper(move |_, r| spoil(r));
        assert_eq!(bridge.step().await, INTERVAL, "{label}: session kept");
        assert_eq!(bridge.executed(), 0, "{label}: a command ran");
        let log = logs.take();
        let line = format!("WARN latticeshield_bridge::control_plane: control plane: heartbeat failed (will retry): {reason}");
        assert!(log.contains(&line), "{label}: {log}");
        assert_eq!(log.lines().count(), 1, "{label}: {log}");
        let last = cloud.last();
        assert_eq!(
            (last.path.as_str(), last.verdict),
            (HEARTBEAT, Ok(())),
            "{label}"
        );
        let payload = last.payload();
        assert_eq!(payload["seq"], i + 1, "{label}");
        assert_eq!(payload["acks"], json!([]), "{label}");
        nonces.insert(payload["nonce"].to_string());
    }
    assert_eq!(nonces.len(), attempts, "a fresh nonce per attempt");
    assert_eq!(cloud.exchanges().len(), 1 + attempts, "one request each");

    cloud.honest();
    assert_eq!(bridge.step().await, INTERVAL);
    assert_eq!(bridge.executed(), 1);
    bridge.stop().await;
}

/// Answers that were genuine once, or for someone else, are worth nothing here.
#[tokio::test]
async fn replayed_and_crossed_answers_are_refused() {
    let logs = Logs::capture();
    let (cloud, mut bridge) = registered(Options::default()).await;
    let register_answer = cloud.last().answer;
    cloud.queue("agent-1", 1, "Rotate", json!({}));
    assert_eq!(bridge.step().await, INTERVAL);
    assert_eq!(bridge.executed(), 1);
    let heartbeat_answer = cloud.last().answer;

    // Another bridge of the same cloud, whose requests name this bridge's nonce.
    cloud.add_token("another token of thirty-two chars", true);
    let mut other = Bridge::start(
        &cloud,
        Options {
            seed: 2,
            token: Some("another token of thirty-two chars"),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(other.rest().await, INTERVAL);
    let other_key = other.fingerprint.clone();
    assert_ne!(other_key, bridge.fingerprint);
    other.stop().await;

    cloud.queue("agent-1", 2, "Rotate", json!({}));
    let answer_for_other = move |r: &mut Reply| {
        rewrite(r, |p| {
            p["bridge_key"] = json!(other_key);
            p["agent_id"] = json!("agent-2");
        })
    };
    let replay = |body: String| move |r: &mut Reply| r.raw = Some(body.clone());
    for (label, tamper, reason) in [
        case(
            "previous heartbeat answer",
            replay(heartbeat_answer.clone()),
            OTHER_NONCE,
        ),
        case(
            "registration answer",
            replay(register_answer.clone()),
            BAD_SIGNATURE,
        ),
        case(
            "the other bridge's, with this nonce",
            answer_for_other,
            OTHER_BRIDGE,
        ),
    ] {
        logs.take();
        cloud.tamper(move |_, r| tamper(r));
        assert_eq!(bridge.step().await, INTERVAL, "{label}");
        assert_eq!(bridge.executed(), 0, "{label}");
        let log = logs.take();
        assert!(log.contains(reason), "{label}: {log}");
        assert_eq!(
            cloud.last().payload()["acks"],
            json!([{"id": format!("{:032x}", 1), "result": "done"}]),
            "{label}"
        );
    }

    // The same when the bridge is registering.
    cloud.honest();
    cloud.expire_sessions();
    assert!(is_backoff(bridge.step().await, 5));
    for (label, body, reason) in [
        ("previous registration answer", register_answer, OTHER_NONCE),
        ("heartbeat answer", heartbeat_answer, BAD_SIGNATURE),
    ] {
        logs.take();
        cloud.tamper(move |_, r| r.raw = Some(body.clone()));
        assert_ne!(bridge.step().await, INTERVAL, "{label}");
        let log = logs.take();
        assert!(log.contains(reason), "{label}: {log}");
    }
    cloud.honest();
    assert_eq!(bridge.step().await, INTERVAL);
    bridge.stop().await;
}

// ── Commands ──────────────────────────────────────────────────────────────────

/// A command runs once however often it arrives; each arrival is acked with the result
/// of that one run. Unknown types and bad arguments run nothing and say so.
#[tokio::test]
async fn commands_run_once_and_every_arrival_is_acked() {
    let logs = Logs::capture();
    let (cloud, mut bridge) = registered(Options::default()).await;
    let ack = |id: u128, result: &str| json!({"id": format!("{id:032x}"), "result": result});
    cloud.tamper(|_, r| {
        rewrite(r, |p| {
            p["commands"] = json!([
                rotate(1),
                rotate(1),
                {"id": format!("{:032x}", 2), "type": "Reboot\n", "args": {"now": true}},
                {"id": format!("{:032x}", 3), "type": "Rotate", "args": {"now": true}},
                {"id": format!("{:032x}", 4), "type": "rotate", "args": {}},
            ])
        })
    });
    logs.take();
    bridge.step().await;
    assert_eq!(bridge.executed(), 1);
    let log = logs.take();
    assert!(
        log.contains(
            r#"command of an unsupported type id=00000000000000000000000000000002 kind="Reboot\n""#
        ),
        "{log}"
    );
    assert!(log.contains("Rotate takes no arguments"), "{log}");
    let acks = json!([
        ack(1, "done"),
        ack(2, "unsupported"),
        ack(3, "failed"),
        ack(4, "unsupported"),
    ]);
    for _ in 0..3 {
        bridge.step().await;
        assert_eq!(bridge.executed(), 0, "a repeated command ran again");
        assert_eq!(cloud.last().payload()["acks"], acks);
    }

    // A known id stays what it was, whatever the repeated command says.
    cloud.tamper(|_, r| {
        rewrite(
            r,
            |p| {
                p["commands"] = json!([{"id": format!("{:032x}", 2), "type": "Rotate", "args": {}}])
            },
        )
    });
    bridge.step().await;
    bridge.step().await;
    assert_eq!(bridge.executed(), 0);
    let last = cloud.last().payload();
    assert_eq!(last["acks"], json!([ack(2, "unsupported")]));
    bridge.stop().await;
}

/// The last 256 ids are remembered, no more.
#[tokio::test]
async fn the_last_256_command_ids_are_remembered() {
    let (cloud, mut bridge) = registered(Options::default()).await;
    let send = |ids: std::ops::Range<u128>| {
        cloud.tamper(move |_, r| {
            rewrite(r, |p| p["commands"] = ids.clone().map(rotate).collect());
        })
    };
    for first in (0..256).step_by(16) {
        send(first..first + 16);
        bridge.step().await;
        assert_eq!(bridge.executed(), 16);
    }
    send(0..1);
    bridge.step().await;
    assert_eq!(bridge.executed(), 0, "the oldest of 256 is still known");
    send(256..257);
    bridge.step().await;
    assert_eq!(bridge.executed(), 1);
    send(1..2);
    bridge.step().await;
    assert_eq!(bridge.executed(), 0);
    send(0..1);
    bridge.step().await;
    assert_eq!(bridge.executed(), 1, "the oldest of 257 was forgotten");
    bridge.stop().await;
}

/// Acks are repeated until an answer verifies, so a lost heartbeat loses none.
#[tokio::test]
async fn acks_are_sent_until_an_answer_verifies() {
    let (cloud, mut bridge) = registered(Options::default()).await;
    cloud.queue("agent-1", 1, "Rotate", json!({}));
    bridge.step().await;
    let done = json!([{"id": format!("{:032x}", 1), "result": "done"}]);
    cloud.tamper(|_, r| r.status = 502);
    for _ in 0..2 {
        bridge.step().await;
        assert_eq!(cloud.last().payload()["acks"], done);
    }
    cloud.honest();
    bridge.step().await;
    assert_eq!(cloud.last().payload()["acks"], done);
    bridge.step().await;
    assert_eq!(cloud.last().payload()["acks"], json!([]));
    assert_eq!(bridge.executed(), 1);
    bridge.stop().await;
}

/// With nobody left to run commands the ack says so.
#[tokio::test]
async fn a_command_nobody_runs_is_acked_failed() {
    let logs = Logs::capture();
    let (cloud, mut bridge) = registered(Options::default()).await;
    bridge.commands.close();
    cloud.queue("agent-1", 1, "Rotate", json!({}));
    bridge.step().await;
    assert!(logs.take().contains("nothing runs commands"));
    bridge.step().await;
    let acked = cloud.agent("agent-1").acked;
    assert_eq!((acked.len(), acked[0].result.as_str()), (1, "failed"));
    bridge.stop().await;
}

// ── State machine ─────────────────────────────────────────────────────────────

/// Two failures, then success.
#[tokio::test]
async fn registration_that_fails_twice_succeeds_the_third_time() {
    let logs = Logs::capture();
    let cloud = cloud();
    cloud.tamper(|_, r| r.status = 503);
    let mut bridge = Bridge::start(&cloud, Options::default()).await;
    let first = bridge.rest().await;
    assert!(is_backoff(first, 5), "{first:?}");
    let second = bridge.step().await;
    assert!(is_backoff(second, 10), "{second:?}");
    let log = logs.take();
    for wait in [first, second] {
        let field = format!("retry_in_ms={}", wait.as_millis());
        assert!(log.contains(&field), "{field}: {log}");
    }
    cloud.honest();
    assert_eq!(bridge.step().await, INTERVAL);
    let sent: Vec<_> = cloud.exchanges().into_iter().map(|e| e.path).collect();
    assert_eq!(sent, [REGISTER; 3]);
    bridge.stop().await;
}

/// 5 s doubling to 300 s, each wait random in [d/2, d]. A registration that succeeds
/// does not reset it; a verified heartbeat answer does, and a refused one does not.
#[tokio::test]
async fn backoff_doubles_to_300_s_and_only_a_verified_heartbeat_resets_it() {
    let cloud = cloud();
    cloud.tamper(|_, r| r.status = 503);
    let mut bridge = Bridge::start(&cloud, Options::default()).await;
    let mut rest = bridge.rest().await;
    let mut distinct = BTreeSet::new();
    for max in [5, 10, 20, 40, 80, 160, 300, 300, 300] {
        assert!(is_backoff(rest, max), "{rest:?} for {max}");
        distinct.insert(rest.as_millis() * 1000 / u128::from(max));
        rest = bridge.step().await;
    }
    assert!(distinct.len() > 5, "not random: {distinct:?}");

    // Registered, but no heartbeat verifies before the session is lost.
    cloud.honest();
    assert_eq!(bridge.step().await, INTERVAL);
    cloud.tamper(|_, r| r.status = 500);
    assert_eq!(bridge.step().await, INTERVAL);
    cloud.tamper(|_, r| r.status = 404);
    let rest = bridge.step().await;
    assert!(is_backoff(rest, 300), "{rest:?}");

    // One verified heartbeat, then the session is lost.
    cloud.honest();
    assert_eq!(bridge.step().await, INTERVAL);
    assert_eq!(bridge.step().await, INTERVAL);
    cloud.tamper(|_, r| r.status = 404);
    let rest = bridge.step().await;
    assert!(is_backoff(rest, 5), "{rest:?}");
    bridge.stop().await;
}

/// A session the cloud forgot: 404, a backoff, a new registration without using the
/// (spent) token again, and a new session that counts from 1.
#[tokio::test]
async fn a_lost_session_leads_to_a_new_registration() {
    let logs = Logs::capture();
    let (cloud, mut bridge) = registered(Options::default()).await;
    bridge.step().await;
    bridge.step().await;
    let old = cloud.last().payload();
    // One second longer without a heartbeat than a session lives.
    cloud.set_now(NOW + 3601);
    bridge.clock.0.now.store(NOW + 3601, Ordering::SeqCst);
    logs.take();
    assert!(is_backoff(bridge.step().await, 5));
    assert_eq!(cloud.last().verdict, Err(Refusal(404, "session")));
    let log = logs.take();
    assert!(
        log.contains("the control plane does not know this session"),
        "{log}"
    );
    assert_eq!(bridge.step().await, INTERVAL);
    assert_eq!(bridge.step().await, INTERVAL);
    let new = cloud.last();
    assert_eq!(new.verdict, Ok(()));
    let new = new.payload();
    assert_eq!((&old["seq"], &new["seq"]), (&json!(2), &json!(1)));
    assert_ne!(old["session"], new["session"]);
    assert_eq!(old["agent_id"], new["agent_id"]);
    assert_eq!(cloud.agents().len(), 1);
    bridge.stop().await;
}

/// A request without an answer ends at its time limit; the late answer is worthless
/// because the next request has another nonce. Nothing is sent while one is in flight.
#[tokio::test]
async fn a_request_that_takes_too_long_is_given_up() {
    let logs = Logs::capture();
    let (cloud, mut bridge) = registered(Options::default()).await;
    cloud.queue("agent-1", 1, "Rotate", json!({}));
    cloud.tamper(|_, r| r.hold = true);
    bridge.clock.0.wake.add_permits(1);
    wait_for_requests(&cloud, 2).await;
    assert!(bridge.sleeps.try_recv().is_err(), "no rest while in flight");
    let late = cloud.last();
    bridge.clock.0.give_up.notify_one();
    assert_eq!(bridge.rest().await, INTERVAL);
    let log = logs.take();
    assert!(
        log.contains("heartbeat failed (will retry): no complete answer in time"),
        "{log}"
    );
    assert_eq!(cloud.exchanges().len(), 2, "one request at a time");

    cloud.tamper(move |_, r| r.raw = Some(late.answer.clone()));
    assert_eq!(bridge.step().await, INTERVAL);
    assert!(logs.take().contains(OTHER_NONCE));
    assert_eq!(bridge.executed(), 0);
    bridge.stop().await;
}

async fn wait_for_requests(cloud: &Cloud, n: usize) {
    tokio::time::timeout(HANG, async {
        while cloud.exchanges().len() < n {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the request never arrived");
}

/// Shutdown ends the client wherever it is, and nothing more is sent.
#[tokio::test]
async fn shutdown_interrupts_every_wait_and_every_request() {
    let logs = Logs::capture();
    // During a backoff.
    let cloud = cloud();
    cloud.tamper(|_, r| r.status = 503);
    let mut bridge = Bridge::start(&cloud, Options::default()).await;
    assert!(is_backoff(bridge.rest().await, 5));
    bridge.stop().await;
    assert_eq!(cloud.exchanges().len(), 1);

    // During a registration.
    cloud.tamper(|_, r| r.hold = true);
    let bridge = Bridge::start(&cloud, Options::default()).await;
    wait_for_requests(&cloud, 2).await;
    bridge.stop().await;

    // Between two heartbeats.
    cloud.honest();
    let options = Options {
        seed: 3,
        ..Default::default()
    };
    cloud.add_token(TOKEN, false);
    let mut bridge = Bridge::start(&cloud, options).await;
    assert_eq!(bridge.rest().await, INTERVAL);
    bridge.stop().await;
    assert_eq!(cloud.exchanges().len(), 3);

    // During a heartbeat.
    let (cloud, bridge) = registered(Options::default()).await;
    cloud.tamper(|_, r| r.hold = true);
    bridge.clock.0.wake.add_permits(1);
    wait_for_requests(&cloud, 2).await;
    bridge.stop().await;
    assert_eq!(cloud.exchanges().len(), 2);
    let log = logs.take();
    assert_eq!(log.matches("stopped by the shutdown signal").count(), 4);
}

// ── Requests the cloud refuses ────────────────────────────────────────────────

/// The cloud turns away a bridge that pins another cloud's key, whose clock is off or
/// that cannot prove an install token. Nothing is stored, and the bridge keeps trying.
#[tokio::test]
async fn a_bridge_the_cloud_refuses_is_not_enrolled_and_keeps_trying() {
    const WRONG: &str = "correct horse battery staple 0002";
    let refused = |options: Options, now: u64, refusal: Refusal| async move {
        let logs = Logs::capture();
        let cloud = cloud();
        cloud.set_now(now);
        let mut bridge = Bridge::start(&cloud, options).await;
        assert!(is_backoff(bridge.rest().await, 5), "{refusal:?}");
        assert_eq!(cloud.last().verdict, Err(refusal));
        assert!(cloud.agents().is_empty(), "{refusal:?}");
        let log = logs.take();
        let status = format!(
            "registration failed: the control plane answered HTTP {}",
            refusal.0
        );
        assert!(log.contains(&status), "{log}");
        assert!(is_backoff(bridge.step().await, 10), "{refusal:?}");
        assert_eq!(cloud.exchanges().len(), 2);
        bridge.stop().await;
    };
    let pins_other = Options {
        pinned: key(MlDsa87, 0xEE),
        ..Default::default()
    };
    refused(pins_other, NOW, Refusal(421, "cloud_key")).await;
    refused(Options::default(), NOW + 301, Refusal(401, "ts")).await;
    refused(Options::default(), NOW - 301, Refusal(401, "ts")).await;
    for token in [None, Some(WRONG)] {
        let options = Options {
            token,
            ..Default::default()
        };
        refused(options, NOW, Refusal(403, "enrolment")).await;
    }

    // At the limit of the clock difference the bridge is accepted.
    let cloud = cloud();
    cloud.set_now(NOW + 300);
    let mut bridge = Bridge::start(&cloud, Options::default()).await;
    assert_eq!(bridge.rest().await, INTERVAL);
    bridge.stop().await;

    // The single-use token is spent: another key cannot enrol with it, this one may
    // register again without it.
    let other = Options {
        seed: 2,
        ..Default::default()
    };
    let mut bridge = Bridge::start(&cloud, other).await;
    assert!(is_backoff(bridge.rest().await, 5));
    assert_eq!(cloud.last().verdict, Err(Refusal(403, "enrolment")));
    bridge.stop().await;
    let again = Options {
        token: None,
        rng: 2,
        ..Default::default()
    };
    let mut bridge = Bridge::start(&cloud, again).await;
    assert_eq!(bridge.rest().await, INTERVAL);
    assert_eq!(cloud.agents().len(), 1);
    bridge.stop().await;
}

/// Sends `body` to the cloud as an attacker on the network would.
fn inject(cloud: &Cloud, path: &str, body: &str) -> Result<(), Refusal> {
    cloud.handle(path, body.as_bytes()).0
}

/// Captured requests, replayed, changed or signed for another purpose, are refused
/// without touching the state; the bridge then goes on undisturbed.
#[tokio::test]
async fn captured_or_forged_requests_change_nothing_at_the_cloud() {
    let (cloud, mut bridge) = registered(Options::default()).await;
    let register = cloud.last().request;
    bridge.step().await;
    let first = cloud.last().request;
    bridge.step().await;
    cloud.queue("agent-1", 1, "Rotate", json!({}));
    let state = |cloud: &Cloud| {
        let agent = cloud.agent("agent-1");
        let agents = cloud.agents().len();
        (
            agents,
            agent.sessions,
            agent.queue.len(),
            agent.acked,
            agent.metrics,
        )
    };
    let before = state(&cloud);

    let signer = key(MlDsa65, 1);
    let payload_of = |request: &str| -> String {
        let envelope: Value = serde_json::from_str(request).unwrap();
        envelope["signed_payload"].as_str().unwrap().to_string()
    };
    let enrolment: Value = serde_json::from_str::<Value>(&register).unwrap()["enrolment"].clone();
    // A request signed by the bridge's own key under `context`.
    let signed = |path: &str, payload: &str, context: &[u8]| {
        let text = envelope(payload, &signer, context, &mut TestRng::new(5));
        if path == REGISTER {
            let mut text: Value = serde_json::from_str(&text).unwrap();
            text["enrolment"] = enrolment.clone();
            return text.to_string();
        }
        text
    };
    let edit = |request: &str, f: &dyn Fn(&mut Value)| {
        let mut payload: Value = serde_json::from_str(&payload_of(request)).unwrap();
        f(&mut payload);
        payload.to_string()
    };

    // Replays.
    assert_eq!(
        inject(&cloud, REGISTER, &register),
        Err(Refusal(409, "nonce"))
    );
    assert_eq!(inject(&cloud, HEARTBEAT, &first), Err(Refusal(409, "seq")));
    let last = cloud.exchanges()[2].request.clone();
    assert_eq!(inject(&cloud, HEARTBEAT, &last), Err(Refusal(409, "seq")));
    assert!(inject(&cloud, HEARTBEAT, &register).is_err());
    assert!(inject(&cloud, REGISTER, &first).is_err());

    // Each message signed under each other context.
    for (path, request, own) in [
        (REGISTER, &register, sig::BRIDGE_REGISTER_CONTEXT),
        (HEARTBEAT, &first, sig::BRIDGE_HEARTBEAT_CONTEXT),
    ] {
        let fresh = edit(request, &|p| {
            p["nonce"] = json!("ab".repeat(32));
            if p.get("seq").is_some() {
                p["seq"] = json!(100);
            }
        });
        for context in [
            sig::BRIDGE_REGISTER_CONTEXT,
            sig::BRIDGE_HEARTBEAT_CONTEXT,
            sig::CLOUD_REGISTER_CONTEXT,
            sig::CLOUD_COMMAND_CONTEXT,
            sig::SERVER_HELLO_CONTEXT,
            b"",
        ] {
            if context != own {
                let forged = signed(path, &fresh, context);
                assert_eq!(
                    inject(&cloud, path, &forged),
                    Err(Refusal(401, "signature"))
                );
            }
        }
        // Changed after signing.
        let sent = signed(path, &fresh, own);
        let respaced = sent.replacen(r#",\""#, r#", \""#, 1);
        assert_ne!(sent, respaced);
        assert_eq!(
            inject(&cloud, path, &respaced),
            Err(Refusal(401, "signature"))
        );

        // Signed correctly, but not what the specification allows.
        for (label, bad) in [
            ("unknown field", edit(&sent, &|p| p["x"] = json!(1))),
            (
                "missing field",
                edit(&sent, &|p| {
                    drop(p.as_object_mut().unwrap().remove("version"))
                }),
            ),
            ("2^53", edit(&sent, &|p| p["ts"] = json!(1u64 << 53))),
            (
                "short nonce",
                edit(&sent, &|p| p["nonce"] = json!("ab".repeat(31))),
            ),
            (
                "duplicate field",
                payload_of(&sent).replacen('{', r#"{"ts":1,"#, 1),
            ),
            ("not an object", "[]".to_string()),
        ] {
            let request = signed(path, &bad, own);
            assert_eq!(
                inject(&cloud, path, &request),
                Err(Refusal(400, "malformed")),
                "{label}"
            );
        }
        // Meant for another cloud.
        let other = keyfile::fingerprint(&key(MlDsa87, 0xEE).verifying_key());
        let misdirected = signed(path, &edit(&sent, &|p| p["cloud_key"] = json!(other)), own);
        assert_eq!(
            inject(&cloud, path, &misdirected),
            Err(Refusal(421, "cloud_key"))
        );
        // Not in the 300 s around the cloud's clock.
        let stale = signed(path, &edit(&sent, &|p| p["ts"] = json!(NOW - 301)), own);
        assert_eq!(inject(&cloud, path, &stale), Err(Refusal(401, "ts")));
    }

    // Heartbeats of no known agent or session.
    for (field, value, check) in [
        ("agent_id", json!("agent-9"), "agent"),
        ("session", json!("cd".repeat(32)), "session"),
    ] {
        let lost = edit(&first, &|p| p[field] = value.clone());
        let lost = signed(HEARTBEAT, &lost, sig::BRIDGE_HEARTBEAT_CONTEXT);
        assert_eq!(inject(&cloud, HEARTBEAT, &lost), Err(Refusal(404, check)));
    }

    // A hostile TLS edge that saw the enrolment proof cannot enrol its own key with it.
    let thief = key(MlDsa65, 0x66);
    cloud.add_token(TOKEN, true); // unspent again, the best case for the thief
    use base64::Engine as _;
    let vk = base64::engine::general_purpose::STANDARD
        .encode(keyfile::encode_verifying_key(&thief.verifying_key()));
    let stolen = edit(&register, &|p| p["key"] = json!(vk));
    let stolen = envelope(
        &stolen,
        &thief,
        sig::BRIDGE_REGISTER_CONTEXT,
        &mut TestRng::new(6),
    );
    let mut stolen: Value = serde_json::from_str(&stolen).unwrap();
    stolen["enrolment"] = enrolment.clone();
    let stolen = stolen.to_string();
    assert_eq!(
        inject(&cloud, REGISTER, &stolen),
        Err(Refusal(403, "enrolment"))
    );

    assert_eq!(state(&cloud), before);

    // The bridge's own next heartbeat is accepted and gets its command.
    assert_eq!(bridge.step().await, INTERVAL);
    assert_eq!(cloud.last().verdict, Ok(()));
    assert_eq!(bridge.executed(), 1);
    bridge.stop().await;
}

/// What `CONTROL_PLANE.md` decides about the edges of a registration.
#[tokio::test]
async fn the_cloud_decides_the_edges_of_a_registration_as_documented() {
    let (known, bridge) = registered(Options::default()).await;
    let request = known.last().request;
    bridge.stop().await;
    // A registration with its payload changed, signed again, and its envelope changed.
    let request_with = |payload: &dyn Fn(&mut Value), edit: &dyn Fn(&mut Value)| {
        let mut envelope_json: Value = serde_json::from_str(&request).unwrap();
        let text = envelope_json["signed_payload"].as_str().unwrap();
        let mut p: Value = serde_json::from_str(text).unwrap();
        p["nonce"] = json!("ab".repeat(32));
        payload(&mut p);
        let (signer, rng) = (key(MlDsa65, 1), &mut TestRng::new(7));
        // Whitespace around the payload is part of the signed text.
        let text = format!("\n {p}\t");
        let signed = envelope(&text, &signer, sig::BRIDGE_REGISTER_CONTEXT, rng);
        let signed: Value = serde_json::from_str(&signed).unwrap();
        envelope_json["signed_payload"] = signed["signed_payload"].clone();
        envelope_json["signature"] = signed["signature"].clone();
        edit(&mut envelope_json);
        envelope_json.to_string()
    };
    let same = |_: &mut Value| {};

    // The signature string is judged by the signature check, `enrolment` by its form.
    for (label, edit, refusal) in [
        (
            "signature that is not base64",
            &(|e: &mut Value| e["signature"] = json!("!")) as &dyn Fn(&mut Value),
            Refusal(401, "signature"),
        ),
        (
            "signature of another length",
            &|e| e["signature"] = json!("AAAA"),
            Refusal(401, "signature"),
        ),
        (
            "enrolment without mac",
            &|e| e["enrolment"] = json!({"token_id": "0".repeat(32)}),
            Refusal(400, "malformed"),
        ),
        (
            "enrolment with a number",
            &|e| e["enrolment"]["mac"] = json!(1),
            Refusal(400, "malformed"),
        ),
        (
            "no enrolment member",
            &|e| drop(e.as_object_mut().unwrap().remove("enrolment")),
            Refusal(400, "malformed"),
        ),
    ] {
        let body = request_with(&same, edit);
        assert_eq!(inject(&known, REGISTER, &body), Err(refusal), "{label}");
    }
    let odd_proof = |e: &mut Value| e["enrolment"] = json!({"token_id": "", "mac": "XYZ"});

    // To a cloud that does not know the key, an odd proof fails in step 7, after the
    // nonce was used; the same request again fails in step 6.
    let new = cloud();
    let body = request_with(&same, &odd_proof);
    let no_enrolment = Err(Refusal(403, "enrolment"));
    assert_eq!(inject(&new, REGISTER, &body), no_enrolment);
    assert_eq!(inject(&new, REGISTER, &body), Err(Refusal(409, "nonce")));
    // An enrolled key's proof is not looked at. JSON whitespace may surround the body.
    let spaced = format!("\r\n {body}\t");
    assert_eq!(inject(&known, REGISTER, &spaced), Ok(()));
    let marked = format!("\u{feff}{body}");
    let malformed = Err(Refusal(400, "malformed"));
    assert_eq!(inject(&known, REGISTER, &marked), malformed);

    // Names: suites and commands are stored as sent, listeners must be known and distinct.
    let names = |p: &mut Value| {
        p["nonce"] = json!("cd".repeat(32));
        p["suites"] = json!(["future", "future"]);
        p["commands"] = json!(["Rotate", "Rotate", "Future"]);
    };
    assert_eq!(
        inject(&known, REGISTER, &request_with(&names, &same)),
        Ok(())
    );
    let stored = known.agent("agent-1").registration;
    assert_eq!(stored.suites, ["future", "future"]);
    assert_eq!(stored.commands, ["Rotate", "Rotate", "Future"]);
    for listeners in [json!(["tcp", "tcp"]), json!(["tcp", "udp"])] {
        let body = request_with(&|p| p["listeners"] = listeners.clone(), &same);
        assert_eq!(inject(&known, REGISTER, &body), malformed, "{listeners}");
    }
}

/// Any 2xx status does if the body is a valid envelope; a 204 has no body.
#[tokio::test]
async fn any_2xx_with_a_valid_envelope_is_an_answer() {
    let logs = Logs::capture();
    let (cloud, mut bridge) = registered(Options::default()).await;
    for (status, runs) in [(201, 1), (299, 1), (204, 0)] {
        cloud.queue("agent-1", status.into(), "Rotate", json!({}));
        cloud.tamper(move |_, r| r.status = status);
        logs.take();
        assert_eq!(bridge.step().await, INTERVAL);
        assert_eq!(bridge.executed(), runs, "{status}");
        let failed = logs
            .take()
            .contains("heartbeat failed (will retry): malformed envelope");
        assert_eq!(failed, runs == 0, "{status}");
    }
    bridge.stop().await;
}

/// The acks of the last verified answer go along into the session after a 404.
#[tokio::test]
async fn acks_survive_a_new_registration() {
    let (cloud, mut bridge) = registered(Options::default()).await;
    cloud.queue("agent-1", 1, "Rotate", json!({}));
    bridge.step().await;
    cloud.expire_sessions();
    assert!(is_backoff(bridge.step().await, 5));
    assert_eq!(bridge.step().await, INTERVAL);
    bridge.step().await;
    let payload = cloud.last().payload();
    assert_eq!(payload["seq"], 1);
    let done = json!([{"id": format!("{:032x}", 1), "result": "done"}]);
    assert_eq!(payload["acks"], done);
    assert_eq!(cloud.agent("agent-1").acked.len(), 1);
    assert_eq!(bridge.executed(), 1);
    bridge.stop().await;
}
