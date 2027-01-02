//! Messages of control-plane protocol v2. `CONTROL_PLANE.md` is the specification.
//!
//! Every message is an envelope `{"signed_payload", "signature"}`: the signature covers
//! the exact bytes of the `signed_payload` text and is checked before that text is
//! parsed. This module has no clock, no network and no state.

use std::fmt;

use anyhow::{bail, ensure};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use hkdf::hmac::{Hmac, Mac};
use latticeshield_crypto::keyfile;
use latticeshield_crypto::sig::{self, Signature, SigningKey, VerifyingKey};
use serde::de::{DeserializeOwned, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha384};

pub const REGISTER_PATH: &str = "/api/v2/agents/register";
pub const HEARTBEAT_PATH: &str = "/api/v2/agents/heartbeat";
/// Largest body either side accepts.
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// Most commands in one answer, and so most acks in one heartbeat.
pub const MAX_COMMANDS: usize = 16;
/// Largest integer every JSON implementation represents exactly.
const MAX_INTEGER: u64 = (1 << 53) - 1;
/// The command types this bridge runs.
pub const COMMANDS: [&str; 1] = ["Rotate"];

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn as_hex<S: Serializer, const N: usize>(bytes: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&hex(bytes))
}

fn saturating<S: Serializer>(n: &u64, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_u64((*n).min(MAX_INTEGER))
}

// ── Requests ──────────────────────────────────────────────────────────────────

/// Signed payload of a registration. The field order is the one written.
#[derive(Serialize)]
pub struct RegisterRequest<'a> {
    /// Fingerprint of the pinned cloud key: who this message is for.
    pub cloud_key: &'a str,
    /// Fresh per attempt; names the session if the cloud accepts.
    pub nonce: &'a str,
    #[serde(serialize_with = "saturating")]
    pub ts: u64,
    /// The bridge's whole `LSK2` verifying-key file.
    #[serde(serialize_with = "key_file")]
    pub key: &'a VerifyingKey,
    pub name: &'a str,
    pub version: &'a str,
    pub suites: &'a [&'a str],
    pub listeners: &'a [&'a str],
    pub commands: &'a [&'a str],
}

fn key_file<S: Serializer>(key: &&VerifyingKey, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&STANDARD.encode(keyfile::encode_verifying_key(key)))
}

/// Proof that the sender holds an install token, which itself is never sent.
#[derive(Serialize)]
struct Enrolment {
    token_id: String,
    mac: String,
}

fn enrolment(token: &str, signed_payload: &str) -> anyhow::Result<Enrolment> {
    let id = Sha384::new()
        .chain_update(b"latticeshield-v2-enrolment-id\0")
        .chain_update(token)
        .finalize();
    let mac = Hmac::<Sha384>::new_from_slice(token.as_bytes())?
        .chain_update(b"latticeshield-v2-enrolment\0")
        .chain_update(signed_payload)
        .finalize();
    Ok(Enrolment {
        token_id: hex(&id[..16]),
        mac: hex(&mac.into_bytes()),
    })
}

/// Signed payload of a heartbeat. The field order is the one written.
#[derive(Serialize)]
pub struct HeartbeatRequest<'a> {
    pub cloud_key: &'a str,
    pub agent_id: &'a str,
    /// Nonce of the registration this heartbeat belongs to.
    pub session: &'a str,
    /// 1 for the first attempt of a session, then one more per attempt.
    pub seq: u64,
    pub nonce: &'a str,
    #[serde(serialize_with = "saturating")]
    pub ts: u64,
    #[serde(serialize_with = "saturating")]
    pub uptime_secs: u64,
    pub version: &'a str,
    pub metrics: Metrics,
    pub acks: &'a [Ack],
    pub audit: Option<AuditWitness>,
}

#[derive(Serialize)]
pub struct Metrics {
    #[serde(serialize_with = "saturating")]
    pub connections_active: u64,
    #[serde(serialize_with = "saturating")]
    pub connections_total: u64,
    #[serde(serialize_with = "saturating")]
    pub bytes_transmitted_total: u64,
    #[serde(serialize_with = "saturating")]
    pub channel_errors_total: u64,
}

/// What became of one command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Ack {
    pub id: String,
    pub result: CommandResult,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CommandResult {
    Done,
    Unsupported,
    Failed,
}

/// The latest signed checkpoint of the bridge's audit log, kept by the cloud as an
/// outside witness: a later log that contradicts it shows that the log was rewritten.
// The binary sends none until the bridge writes an audit log.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct AuditWitness {
    #[serde(serialize_with = "as_hex")]
    pub log_id: [u8; 16],
    /// Sequence number of the checkpoint line, 2 or more.
    pub seq: u64,
    /// Chain value the checkpoint signs.
    #[serde(serialize_with = "as_hex")]
    pub head: [u8; 48],
}

#[derive(Serialize)]
struct RegisterEnvelope {
    signed_payload: String,
    signature: String,
    enrolment: Option<Enrolment>,
}

#[derive(Serialize)]
struct HeartbeatEnvelope {
    signed_payload: String,
    signature: String,
}

/// Serializes `payload` once and signs exactly those bytes: (payload, base64 signature).
fn sign(
    payload: &impl Serialize,
    key: &SigningKey,
    context: &[u8],
    rng: &mut impl rand_core::CryptoRngCore,
) -> anyhow::Result<(String, String)> {
    let text = serde_json::to_string(payload)?;
    let signature = sig::sign(key, text.as_bytes(), context, rng)?;
    Ok((text, STANDARD.encode(signature.as_bytes())))
}

/// The body of a registration, with the enrolment proof when there is an install token.
pub fn register_body(
    request: &RegisterRequest,
    install_token: Option<&str>,
    key: &SigningKey,
    rng: &mut impl rand_core::CryptoRngCore,
) -> anyhow::Result<Vec<u8>> {
    let (signed_payload, signature) = sign(request, key, sig::BRIDGE_REGISTER_CONTEXT, rng)?;
    let enrolment = install_token
        .map(|token| enrolment(token, &signed_payload))
        .transpose()?;
    Ok(serde_json::to_vec(&RegisterEnvelope {
        signed_payload,
        signature,
        enrolment,
    })?)
}

/// The body of a heartbeat.
pub fn heartbeat_body(
    request: &HeartbeatRequest,
    key: &SigningKey,
    rng: &mut impl rand_core::CryptoRngCore,
) -> anyhow::Result<Vec<u8>> {
    let (signed_payload, signature) = sign(request, key, sig::BRIDGE_HEARTBEAT_CONTEXT, rng)?;
    Ok(serde_json::to_vec(&HeartbeatEnvelope {
        signed_payload,
        signature,
    })?)
}

// ── Strict parsing ────────────────────────────────────────────────────────────

/// A struct read from a JSON object only: serde alone also takes an array of its
/// fields. Unknown, missing and duplicate fields are refused by the derived code.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(map)).map(Object)
            }
        }
        d.deserialize_map(V(std::marker::PhantomData))
    }
}

fn integer<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let n = u64::deserialize(d)?;
    if n > MAX_INTEGER {
        return Err(serde::de::Error::custom("integer above 2^53-1"));
    }
    Ok(n)
}

fn parse<T: DeserializeOwned>(bytes: &[u8], what: &str) -> anyhow::Result<T> {
    match serde_json::from_slice::<Object<T>>(bytes) {
        Ok(Object(value)) => Ok(value),
        // The text may quote the sender's bytes: escaped and short, it cannot forge
        // or flood log lines.
        Err(e) => {
            let text: String = e.to_string().escape_debug().take(200).collect();
            bail!("malformed {what}: {text}")
        }
    }
}

// ── Answers ───────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerEnvelope {
    signed_payload: String,
    signature: String,
}

/// Signed payload of the answer to a registration.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterAnswer {
    pub agent_id: String,
    bridge_key: String,
    nonce: String,
    /// For the clock-skew log only.
    #[serde(deserialize_with = "integer")]
    pub ts: u64,
}

/// Signed payload of the answer to a heartbeat.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatAnswer {
    agent_id: String,
    bridge_key: String,
    nonce: String,
    /// For the clock-skew log only.
    #[serde(deserialize_with = "integer")]
    pub ts: u64,
    #[serde(deserialize_with = "commands")]
    pub commands: Vec<Command>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub args: Args,
}

/// The `args` object of a command. No command of this version takes arguments, so all
/// that is kept is whether there are any.
#[derive(Debug)]
pub struct Args {
    pub empty: bool,
}

impl<'de> Deserialize<'de> for Args {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Args;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Args, A::Error> {
                let mut empty = true;
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {
                    empty = false;
                }
                Ok(Args { empty })
            }
        }
        d.deserialize_map(V)
    }
}

fn commands<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Command>, D::Error> {
    use serde::de::Error;
    let list = Vec::<Object<Command>>::deserialize(d)?;
    if list.len() > MAX_COMMANDS {
        return Err(D::Error::custom("more than 16 commands"));
    }
    if list.iter().any(|Object(c)| !is_hex(&c.id, 32)) {
        return Err(D::Error::custom(
            "a command id is not 32 lowercase hex digits",
        ));
    }
    if list
        .iter()
        .any(|Object(c)| !(1..=64).contains(&c.kind.len()))
    {
        return Err(D::Error::custom("a command type is not 1 to 64 bytes"));
    }
    Ok(list.into_iter().map(|Object(c)| c).collect())
}

/// The payload of an answer signed by the pinned cloud key under `context`.
fn open<T: DeserializeOwned>(
    body: &[u8],
    cloud_vk: &VerifyingKey,
    context: &[u8],
) -> anyhow::Result<T> {
    let envelope: AnswerEnvelope = parse(body, "envelope")?;
    let signature = STANDARD
        .decode(&envelope.signature)
        .ok()
        .and_then(|raw| Signature::from_bytes(cloud_vk.algorithm(), &raw).ok());
    let payload = envelope.signed_payload.as_bytes();
    ensure!(
        signature.is_some_and(|s| sig::verify(cloud_vk, payload, context, &s).is_ok()),
        "the signature does not verify with the pinned cloud key for this message type"
    );
    parse(payload, "signed payload")
}

/// What an answer must repeat to be the answer to one request of one bridge.
#[derive(Clone, Copy)]
pub struct Expected<'a> {
    pub nonce: &'a str,
    pub bridge_key: &'a str,
}

impl Expected<'_> {
    fn check(&self, nonce: &str, bridge_key: &str) -> anyhow::Result<()> {
        ensure!(
            nonce == self.nonce,
            "the answer repeats another nonce than the one of this request"
        );
        ensure!(
            bridge_key == self.bridge_key,
            "the answer is for the key of another bridge"
        );
        Ok(())
    }
}

/// Checks the answer to a registration, in the order of the specification.
pub fn open_register_answer(
    body: &[u8],
    cloud_vk: &VerifyingKey,
    expected: Expected,
) -> anyhow::Result<RegisterAnswer> {
    let answer: RegisterAnswer = open(body, cloud_vk, sig::CLOUD_REGISTER_CONTEXT)?;
    expected.check(&answer.nonce, &answer.bridge_key)?;
    let id = answer.agent_id.as_bytes();
    ensure!(
        (1..=64).contains(&id.len())
            && id
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')),
        "the agent id is not 1 to 64 characters of A-Z a-z 0-9 _ -"
    );
    Ok(answer)
}

/// Checks the answer to a heartbeat, in the order of the specification. Its commands
/// may be looked at only after this returned `Ok`.
pub fn open_heartbeat_answer(
    body: &[u8],
    cloud_vk: &VerifyingKey,
    expected: Expected,
    agent_id: &str,
) -> anyhow::Result<HeartbeatAnswer> {
    let answer: HeartbeatAnswer = open(body, cloud_vk, sig::CLOUD_COMMAND_CONTEXT)?;
    expected.check(&answer.nonce, &answer.bridge_key)?;
    ensure!(
        answer.agent_id == agent_id,
        "the answer is for another agent"
    );
    Ok(answer)
}
