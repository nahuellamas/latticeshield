//! Reference implementation of the cloud side of control-plane protocol v2, for tests.
//!
//! It performs every check `CONTROL_PLANE.md` asks of the cloud, in its order, with the
//! state in memory. It shares no code with the bridge's control-plane client: only the
//! ML-DSA signatures, the key file format and the fingerprint come from
//! `latticeshield-crypto`. It is not a service: no persistence, no rate limits.
//!
//! [`Cloud::tamper`] lets a test play a hostile or broken cloud or network by changing
//! an answer before or after it is signed.
#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use hkdf::hmac::{Hmac, Mac};
use latticeshield_crypto::keyfile;
use latticeshield_crypto::sig::{self, Signature, SigningKey, VerifyingKey};
use rand_core::{CryptoRng, RngCore};
use serde::de::{DeserializeOwned, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256, Sha384};

pub const REGISTER: &str = "/api/v2/agents/register";
pub const HEARTBEAT: &str = "/api/v2/agents/heartbeat";
const MAX_BODY: usize = 64 * 1024;
/// Largest accepted difference between a request's `ts` and the cloud's clock.
const MAX_SKEW: u64 = 300;
/// A (key, nonce) pair is remembered this long: a request is fresh for at most
/// `MAX_SKEW` before and after the cloud's clock.
const NONCE_TTL: u64 = 2 * MAX_SKEW;
/// A session without heartbeats for longer than this is gone for good.
const SESSION_TTL: u64 = 3600;
const MAX_COMMANDS: usize = 16;

/// Fixed-seed RNG: SHA-256(seed || counter) blocks. For tests only.
pub struct TestRng {
    seed: u64,
    counter: u64,
    block: Vec<u8>,
}

impl TestRng {
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            counter: 0,
            block: Vec::new(),
        }
    }
}

impl RngCore for TestRng {
    fn next_u32(&mut self) -> u32 {
        rand_core::impls::next_u32_via_fill(self)
    }
    fn next_u64(&mut self) -> u64 {
        rand_core::impls::next_u64_via_fill(self)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for d in dest {
            if self.block.is_empty() {
                self.block = Sha256::new()
                    .chain_update(self.seed.to_be_bytes())
                    .chain_update(self.counter.to_be_bytes())
                    .finalize()
                    .to_vec();
                self.counter += 1;
            }
            *d = self.block.pop().unwrap();
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for TestRng {}

// ── Messages ──────────────────────────────────────────────────────────────────

/// A struct read from a JSON object only (serde alone also takes an array).
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(map)).map(Object)
            }
        }
        d.deserialize_map(V(std::marker::PhantomData))
    }
}

/// An object or `null`; the field itself must be present.
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::<Object<T>>::deserialize(d).map(|o| o.map(|Object(v)| v))
}

fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    Object::deserialize(d).map(|Object(v)| v)
}

fn objects<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Vec<T>, D::Error> {
    let list = Vec::<Object<T>>::deserialize(d)?;
    Ok(list.into_iter().map(|Object(v)| v).collect())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterEnvelope {
    signed_payload: String,
    signature: String,
    #[serde(deserialize_with = "nullable")]
    enrolment: Option<Enrolment>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrolment {
    token_id: String,
    mac: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeartbeatEnvelope {
    signed_payload: String,
    signature: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RegisterPayload {
    pub cloud_key: String,
    pub nonce: String,
    pub ts: u64,
    #[serde(rename = "key")]
    pub key_file: String,
    pub name: String,
    pub version: String,
    pub suites: Vec<String>,
    pub listeners: Vec<String>,
    pub commands: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatPayload {
    pub cloud_key: String,
    pub agent_id: String,
    pub session: String,
    pub seq: u64,
    pub nonce: String,
    pub ts: u64,
    pub uptime_secs: u64,
    pub version: String,
    #[serde(deserialize_with = "object")]
    pub metrics: Metrics,
    #[serde(deserialize_with = "objects")]
    pub acks: Vec<Ack>,
    #[serde(deserialize_with = "nullable")]
    pub audit: Option<Witness>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Metrics {
    pub connections_active: u64,
    pub connections_total: u64,
    pub bytes_transmitted_total: u64,
    pub channel_errors_total: u64,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Ack {
    pub id: String,
    pub result: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Witness {
    pub log_id: String,
    pub seq: u64,
    pub head: String,
}

#[derive(Serialize)]
struct RegisterAnswer<'a> {
    agent_id: &'a str,
    bridge_key: &'a str,
    nonce: &'a str,
    ts: u64,
}

#[derive(Serialize)]
struct HeartbeatAnswer<'a> {
    agent_id: &'a str,
    bridge_key: &'a str,
    nonce: &'a str,
    ts: u64,
    commands: &'a [Command],
}

#[derive(Clone, Debug, Serialize)]
pub struct Command {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub args: serde_json::Value,
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_integer(n: u64) -> bool {
    n < 1 << 53
}

/// The sizes and alphabets of a registration payload, and its decoded key.
fn check_register(p: &RegisterPayload) -> Option<VerifyingKey> {
    const LISTENERS: [&str; 5] = ["tcp", "tls", "quic", "ws", "admin"];
    let listeners = &p.listeners;
    let known_once =
        |(i, l): (usize, &String)| LISTENERS.contains(&l.as_str()) && !listeners[..i].contains(l);
    let short = |s: &String| (1..=64).contains(&s.len());
    let ok = is_hex(&p.cloud_key, 96)
        && is_hex(&p.nonce, 64)
        && is_integer(p.ts)
        && (1..=255).contains(&p.name.len())
        && short(&p.version)
        && (1..=2).contains(&p.suites.len())
        && p.suites.iter().all(short)
        && listeners.iter().enumerate().all(known_once)
        && p.commands.len() <= 64
        && p.commands.iter().all(short);
    if !ok {
        return None;
    }
    keyfile::decode_verifying_key(&STANDARD.decode(&p.key_file).ok()?).ok()
}

/// The sizes and alphabets of a heartbeat payload.
fn check_heartbeat(p: &HeartbeatPayload) -> bool {
    let id = p.agent_id.as_bytes();
    let m = &p.metrics;
    let integers = [
        p.seq,
        p.ts,
        p.uptime_secs,
        m.connections_active,
        m.connections_total,
        m.bytes_transmitted_total,
        m.channel_errors_total,
    ];
    let result = |r: &str| matches!(r, "done" | "unsupported" | "failed");
    is_hex(&p.cloud_key, 96)
        && (1..=64).contains(&id.len())
        && id
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(c))
        && is_hex(&p.session, 64)
        && p.seq >= 1
        && is_hex(&p.nonce, 64)
        && integers.into_iter().all(is_integer)
        && (1..=64).contains(&p.version.len())
        && p.acks.len() <= MAX_COMMANDS
        && p.acks
            .iter()
            .all(|a| is_hex(&a.id, 32) && result(&a.result))
        && p.audit.as_ref().is_none_or(|w| {
            is_hex(&w.log_id, 32) && w.seq >= 2 && is_integer(w.seq) && is_hex(&w.head, 96)
        })
}

fn parse<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Refusal> {
    serde_json::from_slice::<Object<T>>(bytes)
        .map(|Object(v)| v)
        .map_err(|_| Refusal(400, "malformed"))
}

fn verify(
    vk: &VerifyingKey,
    payload: &str,
    signature: &str,
    context: &[u8],
) -> Result<(), Refusal> {
    let ok = STANDARD
        .decode(signature)
        .ok()
        .and_then(|raw| Signature::from_bytes(vk.algorithm(), &raw).ok())
        .is_some_and(|s| sig::verify(vk, payload.as_bytes(), context, &s).is_ok());
    if ok {
        Ok(())
    } else {
        Err(Refusal(401, "signature"))
    }
}

pub fn token_id(token: &str) -> String {
    let id = Sha384::new()
        .chain_update(b"latticeshield-v2-enrolment-id\0")
        .chain_update(token)
        .finalize();
    hex(&id[..16])
}

/// HMAC-SHA-384 over the signed payload, compared in constant time.
fn mac_is_valid(secret: &str, signed_payload: &str, mac: &str) -> bool {
    if !is_hex(mac, 96) {
        return false;
    }
    let mac: Vec<u8> = (0..48)
        .map(|i| u8::from_str_radix(&mac[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    Hmac::<Sha384>::new_from_slice(secret.as_bytes())
        .unwrap()
        .chain_update(b"latticeshield-v2-enrolment\0")
        .chain_update(signed_payload)
        .verify_slice(&mac)
        .is_ok()
}

// ── State ─────────────────────────────────────────────────────────────────────

/// HTTP status of a refusal and the name of the check that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal(pub u16, pub &'static str);

struct Token {
    secret: String,
    single_use: bool,
    used: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub last_seq: u64,
    pub last_seen: u64,
}

#[derive(Clone, Debug)]
pub struct Agent {
    vk: VerifyingKey,
    pub registration: RegisterPayload,
    pub sessions: BTreeMap<String, Session>,
    /// Commands without an ack, oldest first.
    pub queue: Vec<Command>,
    /// Acks that removed a command from the queue.
    pub acked: Vec<Ack>,
    pub metrics: Metrics,
    /// Highest witness per audit log and the signed request that carried it.
    pub witnesses: BTreeMap<String, (Witness, String)>,
    /// What an operator must look at, with both signed requests.
    pub alerts: Vec<Alert>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alert {
    pub reason: &'static str,
    pub earlier: String,
    pub later: String,
}

/// One request as it arrived and how it was answered.
#[derive(Clone, Debug)]
pub struct Exchange {
    pub path: String,
    pub request: String,
    /// What the checks of the specification said, before any tampering.
    pub verdict: Result<(), Refusal>,
    /// The body sent back.
    pub answer: String,
}

impl Exchange {
    /// The signed payload of the request, parsed loosely.
    pub fn payload(&self) -> serde_json::Value {
        let envelope: serde_json::Value = serde_json::from_str(&self.request).unwrap();
        serde_json::from_str(envelope["signed_payload"].as_str().unwrap()).unwrap()
    }
}

/// An answer on its way out. A test may change any part of it.
pub struct Reply {
    pub status: u16,
    /// Signed by `signer` under `context` when `raw` is `None`.
    pub payload: String,
    pub context: &'static [u8],
    pub signer: Arc<SigningKey>,
    /// Sent instead of the signed envelope.
    pub raw: Option<String>,
    /// Without `Content-Length`, in chunks.
    pub chunked: bool,
    pub location: Option<String>,
    /// Never answer.
    pub hold: bool,
}

type Tamper = Box<dyn FnMut(&str, &mut Reply) + Send>;

struct State {
    own_keys: Vec<Arc<SigningKey>>,
    /// `None`: the system clock.
    now: Option<u64>,
    rng: TestRng,
    tokens: HashMap<String, Token>,
    /// (key fingerprint, nonce) to the time it may be forgotten.
    nonces: HashMap<(String, String), u64>,
    agents: BTreeMap<String, Agent>,
    exchanges: Vec<Exchange>,
    tamper: Option<Tamper>,
}

pub struct Cloud(Mutex<State>);

impl Cloud {
    /// A cloud that owns `own_keys`.
    pub fn new(own_keys: Vec<SigningKey>, now: Option<u64>) -> Arc<Self> {
        Arc::new(Self(Mutex::new(State {
            own_keys: own_keys.into_iter().map(Arc::new).collect(),
            now,
            rng: TestRng::new(0xC10D),
            tokens: HashMap::new(),
            nonces: HashMap::new(),
            agents: BTreeMap::new(),
            exchanges: Vec::new(),
            tamper: None,
        })))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_now(&self, now: u64) {
        self.state().now = Some(now);
    }

    pub fn add_token(&self, token: &str, single_use: bool) {
        self.state().tokens.insert(
            token_id(token),
            Token {
                secret: token.to_string(),
                single_use,
                used: false,
            },
        );
    }

    pub fn agents(&self) -> BTreeMap<String, Agent> {
        self.state().agents.clone()
    }

    pub fn agent(&self, id: &str) -> Agent {
        self.state().agents[id].clone()
    }

    pub fn exchanges(&self) -> Vec<Exchange> {
        self.state().exchanges.clone()
    }

    pub fn last(&self) -> Exchange {
        self.state().exchanges.last().expect("no request").clone()
    }

    pub fn queue(&self, agent_id: &str, id: u128, kind: &str, args: serde_json::Value) {
        let command = Command {
            id: format!("{id:032x}"),
            kind: kind.to_string(),
            args,
        };
        let mut state = self.state();
        state.agents.get_mut(agent_id).unwrap().queue.push(command);
    }

    /// Forgets every session, as after their lifetime.
    pub fn expire_sessions(&self) {
        for agent in self.state().agents.values_mut() {
            agent.sessions.clear();
        }
    }

    pub fn tamper(&self, f: impl FnMut(&str, &mut Reply) + Send + 'static) {
        self.state().tamper = Some(Box::new(f));
    }

    /// Answers honestly again.
    pub fn honest(&self) {
        self.state().tamper = None;
    }

    /// Handles one request; the verdict is what the specification's checks said.
    pub fn handle(&self, path: &str, body: &[u8]) -> (Result<(), Refusal>, Reply) {
        let state = &mut *self.state();
        let handled = match path {
            _ if body.len() > MAX_BODY => Err(Refusal(400, "size")),
            REGISTER => state.register(body),
            HEARTBEAT => state.heartbeat(body),
            _ => Err(Refusal(404, "path")),
        };
        let verdict = handled.as_ref().map(|_| ()).map_err(|r| *r);
        let (status, signer, payload, raw) = match handled {
            Ok((signer, payload)) => (200, signer, payload, None),
            Err(Refusal(status, reason)) => (
                status,
                Arc::clone(&state.own_keys[0]),
                String::new(),
                Some(format!("{{\"error\":\"{reason}\"}}")),
            ),
        };
        let mut reply = Reply {
            status,
            payload,
            context: match path {
                REGISTER => sig::CLOUD_REGISTER_CONTEXT,
                _ => sig::CLOUD_COMMAND_CONTEXT,
            },
            signer,
            raw,
            chunked: false,
            location: None,
            hold: false,
        };
        if let Some(tamper) = &mut state.tamper {
            tamper(path, &mut reply);
        }
        let answer = match reply.raw.take() {
            Some(raw) => raw,
            None => envelope(&reply.payload, &reply.signer, reply.context, &mut state.rng),
        };
        reply.raw = Some(answer.clone());
        state.exchanges.push(Exchange {
            path: path.to_string(),
            request: String::from_utf8_lossy(body).into_owned(),
            verdict,
            answer,
        });
        (verdict, reply)
    }

    /// Serves HTTP on a loopback port until the runtime ends.
    pub async fn serve(self: &Arc<Self>) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new()
            .fallback(serve_one)
            .with_state(Arc::clone(self));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }
}

/// `{"signed_payload", "signature"}` over the exact bytes of `payload`.
pub fn envelope(payload: &str, signer: &SigningKey, context: &[u8], rng: &mut TestRng) -> String {
    #[derive(Serialize)]
    struct Envelope<'a> {
        signed_payload: &'a str,
        signature: String,
    }
    let signature = sig::sign(signer, payload.as_bytes(), context, rng).unwrap();
    serde_json::to_string(&Envelope {
        signed_payload: payload,
        signature: STANDARD.encode(signature.as_bytes()),
    })
    .unwrap()
}

impl State {
    fn now(&self) -> u64 {
        self.now.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        })
    }

    /// The own key that `fingerprint` names: the one the bridge pins and that answers.
    fn own_key(&self, fingerprint: &str) -> Result<Arc<SigningKey>, Refusal> {
        self.own_keys
            .iter()
            .find(|k| keyfile::fingerprint(&k.verifying_key()) == fingerprint)
            .cloned()
            .ok_or(Refusal(421, "cloud_key"))
    }

    fn register(&mut self, body: &[u8]) -> Result<(Arc<SigningKey>, String), Refusal> {
        // 1. Envelope (the size was checked by the caller).
        let envelope: RegisterEnvelope = parse(body)?;
        // 2. Provisional parse: nothing in it is believed before the signature holds.
        let payload: RegisterPayload = parse(envelope.signed_payload.as_bytes())?;
        let vk = check_register(&payload).ok_or(Refusal(400, "malformed"))?;
        // 3. Proof of possession of the key in the payload.
        verify(
            &vk,
            &envelope.signed_payload,
            &envelope.signature,
            sig::BRIDGE_REGISTER_CONTEXT,
        )?;
        // 4. Audience.
        let signer = self.own_key(&payload.cloud_key)?;
        // 5. Freshness.
        let now = self.now();
        if now.abs_diff(payload.ts) > MAX_SKEW {
            return Err(Refusal(401, "ts"));
        }
        // 6. Not seen before.
        let fingerprint = keyfile::fingerprint(&vk);
        self.nonces.retain(|_, forget_at| *forget_at >= now);
        let pair = (fingerprint.clone(), payload.nonce.clone());
        if self.nonces.contains_key(&pair) {
            return Err(Refusal(409, "nonce"));
        }
        self.nonces.insert(pair, now + NONCE_TTL);
        // 7. An unknown key needs a valid enrolment.
        let enrolled = self.agents.iter().find(|(_, a)| a.vk == vk);
        let enrolled = enrolled.map(|(id, _)| id.clone());
        let mut token = None;
        if enrolled.is_none() {
            let proof = envelope.enrolment.ok_or(Refusal(403, "enrolment"))?;
            let text = &envelope.signed_payload;
            token = self
                .tokens
                .get_mut(&proof.token_id)
                .filter(|t| !t.used && mac_is_valid(&t.secret, text, &proof.mac));
            if token.is_none() {
                return Err(Refusal(403, "enrolment"));
            }
        }
        // 8. All of this in one transaction: the lock is held throughout.
        if let Some(token) = token {
            token.used = token.single_use;
        }
        let id = enrolled.unwrap_or_else(|| format!("agent-{}", self.agents.len() + 1));
        let answer = serde_json::to_string(&RegisterAnswer {
            agent_id: &id,
            bridge_key: &fingerprint,
            nonce: &payload.nonce,
            ts: now,
        })
        .unwrap();
        let agent = self.agents.entry(id).or_insert_with(|| Agent {
            vk,
            registration: payload.clone(),
            sessions: BTreeMap::new(),
            queue: Vec::new(),
            acked: Vec::new(),
            metrics: Metrics::default(),
            witnesses: BTreeMap::new(),
            alerts: Vec::new(),
        });
        let session = Session {
            last_seq: 0,
            last_seen: now,
        };
        agent.sessions.insert(payload.nonce.clone(), session);
        agent.registration = payload;
        Ok((signer, answer))
    }

    fn heartbeat(&mut self, body: &[u8]) -> Result<(Arc<SigningKey>, String), Refusal> {
        // 1. Envelope and provisional parse (the size was checked by the caller).
        let envelope: HeartbeatEnvelope = parse(body)?;
        let payload: HeartbeatPayload = parse(envelope.signed_payload.as_bytes())?;
        if !check_heartbeat(&payload) {
            return Err(Refusal(400, "malformed"));
        }
        // 2. The agent, 3. and the signature by its stored key.
        let vk = match self.agents.get(&payload.agent_id) {
            Some(agent) => agent.vk.clone(),
            None => return Err(Refusal(404, "agent")),
        };
        verify(
            &vk,
            &envelope.signed_payload,
            &envelope.signature,
            sig::BRIDGE_HEARTBEAT_CONTEXT,
        )?;
        // 4. Audience.
        let signer = self.own_key(&payload.cloud_key)?;
        // 5. The session.
        let now = self.now();
        let agent = self.agents.get_mut(&payload.agent_id).unwrap();
        agent
            .sessions
            .retain(|_, s| now.saturating_sub(s.last_seen) <= SESSION_TTL);
        let session = agent
            .sessions
            .get_mut(&payload.session)
            .ok_or(Refusal(404, "session"))?;
        // 6. Freshness.
        if now.abs_diff(payload.ts) > MAX_SKEW {
            return Err(Refusal(401, "ts"));
        }
        // 7. Strictly increasing; the lock makes compare and store one step.
        if payload.seq <= session.last_seq {
            return Err(Refusal(409, "seq"));
        }
        session.last_seq = payload.seq;
        session.last_seen = now;
        // 8. Acks (of commands still queued; any other is ignored) and metrics.
        for ack in payload.acks {
            if let Some(at) = agent.queue.iter().position(|c| c.id == ack.id) {
                agent.queue.remove(at);
                agent.acked.push(ack);
            }
        }
        agent.metrics = payload.metrics;
        // 9. The audit witness. A contradiction is evidence: kept, never refused.
        if let Some(witness) = payload.audit {
            agent.witness(witness, std::str::from_utf8(body).unwrap().to_string());
        }
        let commands = &agent.queue[..agent.queue.len().min(MAX_COMMANDS)];
        let answer = serde_json::to_string(&HeartbeatAnswer {
            agent_id: &payload.agent_id,
            bridge_key: &keyfile::fingerprint(&vk),
            nonce: &payload.nonce,
            ts: now,
            commands,
        })
        .unwrap();
        Ok((signer, answer))
    }
}

impl Agent {
    fn witness(&mut self, witness: Witness, request: String) {
        let alert = match self.witnesses.get(&witness.log_id) {
            Some((known, earlier)) if witness.seq < known.seq => {
                Some(("the audit log went back", earlier.clone()))
            }
            Some((known, earlier)) if witness.seq == known.seq && witness.head != known.head => {
                Some(("the audit log was rewritten", earlier.clone()))
            }
            Some(_) => None,
            None => self
                .witnesses
                .values()
                .next()
                .map(|(_, earlier)| ("another audit log", earlier.clone())),
        };
        if let Some((reason, earlier)) = alert {
            self.alerts.push(Alert {
                reason,
                earlier,
                later: request.clone(),
            });
            // The highest witness of a log stays the reference.
            if self.witnesses.contains_key(&witness.log_id) {
                return;
            }
        }
        self.witnesses
            .insert(witness.log_id.clone(), (witness, request));
    }
}

// ── HTTP ──────────────────────────────────────────────────────────────────────

async fn serve_one(
    axum::extract::State(cloud): axum::extract::State<Arc<Cloud>>,
    request: axum::extract::Request,
) -> axum::response::Response {
    use axum::body::{to_bytes, Body};
    let (head, body) = request.into_parts();
    let path = match head.method.as_str() {
        "POST" => head.uri.path(),
        _ => "",
    };
    // A body over the limit is not read to its end; `handle` refuses it by its size.
    let body = match to_bytes(body, MAX_BODY).await {
        Ok(body) => body.to_vec(),
        Err(_) => vec![b' '; MAX_BODY + 1],
    };
    let (_, reply) = cloud.handle(path, &body);
    if reply.hold {
        std::future::pending::<()>().await;
    }
    let mut response = axum::response::Response::builder().status(reply.status);
    if let Some(location) = reply.location {
        response = response.header("location", location);
    }
    let text = reply.raw.unwrap();
    response
        .body(if reply.chunked {
            Body::from_stream(Chunks(text.into_bytes()))
        } else {
            Body::from(text)
        })
        .unwrap()
}

/// A body sent in chunks of 4 KiB, so without a `Content-Length`.
struct Chunks(Vec<u8>);

impl futures_core::Stream for Chunks {
    type Item = Result<Vec<u8>, std::convert::Infallible>;
    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let at = self.0.len().min(4096);
        let rest = self.0.split_off(at);
        let chunk = std::mem::replace(&mut self.0, rest);
        std::task::Poll::Ready((!chunk.is_empty()).then_some(Ok(chunk)))
    }
}
