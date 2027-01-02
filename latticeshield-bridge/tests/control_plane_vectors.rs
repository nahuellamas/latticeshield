//! Test vectors of control-plane protocol v2, `tests/vectors/control_plane_v2.json`
//! (described in `CONTROL_PLANE.md`).
//!
//! The requests are built by the bridge's own code and the answers by the reference
//! cloud, from fixed seeds, nonces and times. Regenerate the file with
//! `LATTICESHIELD_WRITE_VECTORS=1 cargo test -p latticeshield-bridge --test control_plane_vectors`.

use std::collections::BTreeMap;

use latticeshield_bridge::control_plane::messages::{
    self, Ack, AuditWitness, CommandResult, Expected, HeartbeatRequest, Metrics, RegisterRequest,
};
use latticeshield_crypto::keyfile;
use latticeshield_crypto::sig::{self, SigningKey};
use latticeshield_crypto::suite::SignatureAlgorithm::{self, MlDsa65, MlDsa87};
use serde_json::{json, Value};
use sha2::{Digest, Sha384};

mod reference_cloud;
use reference_cloud::{envelope, hex, Cloud, TestRng, HEARTBEAT, REGISTER};

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/control_plane_v2.json"
);
const NOW: u64 = 1_800_000_000;
const TOKEN: &str = "vector token, 32 characters long";
const VERSION: &str = "0.0.0-vector";

const KEYS: [(&str, SignatureAlgorithm, u8); 5] = [
    ("bridge-65", MlDsa65, 0x01),
    ("bridge-87", MlDsa87, 0x02),
    ("cloud-65", MlDsa65, 0xC1),
    ("cloud-87", MlDsa87, 0xC2),
    // No cloud holds it.
    ("other-cloud", MlDsa65, 0xC3),
];

fn key(name: &str) -> SigningKey {
    let (_, alg, seed) = KEYS.iter().find(|(n, ..)| *n == name).unwrap();
    SigningKey::from_seed(*alg, &[*seed; 32]).unwrap()
}

fn fingerprint(name: &str) -> String {
    keyfile::fingerprint(&key(name).verifying_key())
}

fn nonce(n: u8) -> String {
    hex(&[n; 32])
}

fn register(bridge: &str, cloud: &str, name: &str, n: u8, token: Option<&str>) -> String {
    let signer = key(bridge);
    let suite = match signer.algorithm() {
        MlDsa65 => "x25519-mlkem768",
        MlDsa87 => "p384-mlkem1024",
    };
    let request = RegisterRequest {
        cloud_key: &fingerprint(cloud),
        nonce: &nonce(n),
        ts: NOW,
        key: &signer.verifying_key(),
        name,
        version: VERSION,
        suites: &[suite],
        listeners: &["tcp", "ws"],
        commands: &messages::COMMANDS,
    };
    let body = messages::register_body(&request, token, &signer, &mut TestRng::new(n.into()));
    String::from_utf8(body.unwrap()).unwrap()
}

struct Beat<'a> {
    bridge: &'a str,
    agent_id: &'a str,
    session: u8,
    seq: u64,
    nonce: u8,
    acks: &'a [Ack],
    audit: Option<AuditWitness>,
}

fn heartbeat(beat: Beat) -> String {
    let cloud = beat.bridge.replace("bridge", "cloud");
    let request = HeartbeatRequest {
        cloud_key: &fingerprint(&cloud),
        agent_id: beat.agent_id,
        session: &nonce(beat.session),
        seq: beat.seq,
        nonce: &nonce(beat.nonce),
        ts: NOW + beat.seq,
        uptime_secs: 30 * beat.seq,
        version: VERSION,
        metrics: Metrics {
            connections_active: 1,
            connections_total: 2,
            bytes_transmitted_total: 3,
            channel_errors_total: 4,
        },
        acks: beat.acks,
        audit: beat.audit,
    };
    let rng = &mut TestRng::new(beat.nonce.into());
    let body = messages::heartbeat_body(&request, &key(beat.bridge), rng);
    String::from_utf8(body.unwrap()).unwrap()
}

/// `body` with its payload changed by `f` and signed again by `signer` under `context`.
fn resigned(
    body: &str,
    signer: &str,
    context: &[u8],
    n: u8,
    f: impl FnOnce(String) -> String,
) -> String {
    let mut body: Value = serde_json::from_str(body).unwrap();
    let payload = f(body["signed_payload"].as_str().unwrap().to_string());
    let signed = envelope(&payload, &key(signer), context, &mut TestRng::new(n.into()));
    let signed: Value = serde_json::from_str(&signed).unwrap();
    for field in ["signed_payload", "signature"] {
        body[field] = signed[field].clone();
    }
    body.to_string()
}

fn swap(from: &str, to: &str) -> impl FnOnce(String) -> String {
    let (from, to) = (from.to_string(), to.to_string());
    move |payload| {
        assert!(payload.contains(&from), "{from} in {payload}");
        payload.replacen(&from, &to, 1)
    }
}

/// Runs the requests through a reference cloud and records what it answers.
struct Recorder {
    cloud: std::sync::Arc<Cloud>,
    requests: Vec<Value>,
}

impl Recorder {
    fn add(&mut self, name: &str, path: &str, now: u64, body: &str) -> String {
        self.cloud.set_now(now);
        let (verdict, reply) = self.cloud.handle(path, body.as_bytes());
        let alerts: usize = self.cloud.agents().values().map(|a| a.alerts.len()).sum();
        let (status, check) = verdict.map_or_else(|r| (r.0, json!(r.1)), |()| (200, json!(null)));
        let payload = serde_json::from_str::<Value>(body).unwrap()["signed_payload"].clone();
        self.requests.push(json!({
            "name": name,
            "path": path,
            "now": now,
            "body": body,
            "signed_payload_sha384": hex(&Sha384::digest(payload.as_str().unwrap())),
            "status": status,
            "failed_check": check,
            "alerts": alerts,
        }));
        reply.raw.unwrap()
    }
}

fn cloud() -> std::sync::Arc<Cloud> {
    let cloud = Cloud::new(vec![key("cloud-65"), key("cloud-87")], Some(NOW));
    cloud.add_token(TOKEN, false);
    cloud
}

fn build() -> Value {
    let mut r = Recorder {
        cloud: cloud(),
        requests: Vec::new(),
    };
    const REG: &[u8] = sig::BRIDGE_REGISTER_CONTEXT;
    const BEAT: &[u8] = sig::BRIDGE_HEARTBEAT_CONTEXT;

    // ── Registrations ─────────────────────────────────────────────────────────
    let first = register("bridge-65", "cloud-65", "edge-65", 0x11, Some(TOKEN));
    let register_65 = r.add("register, ML-DSA-65", REGISTER, NOW + 2, &first);
    r.add("the same registration again", REGISTER, NOW + 3, &first);
    let name = "ñandú \"87\"\n\\ 量子";
    let second = register("bridge-87", "cloud-87", name, 0x12, Some(TOKEN));
    // The enrolment proof of the first bridge in the registration of the second.
    let mut borrowed: Value = serde_json::from_str(&second).unwrap();
    borrowed["enrolment"] = serde_json::from_str::<Value>(&first).unwrap()["enrolment"].clone();
    let borrowed = borrowed.to_string();
    r.add("enrolment MAC of another key", REGISTER, NOW, &borrowed);
    let bare = register("bridge-87", "cloud-87", name, 0x13, None);
    r.add("unknown key without enrolment", REGISTER, NOW, &bare);
    let second = register("bridge-87", "cloud-87", name, 0x14, Some(TOKEN));
    let register_87 = r.add(
        "register, ML-DSA-87, escaped and non-ASCII name",
        REGISTER,
        NOW,
        &second,
    );
    let fresh = register("bridge-65", "cloud-65", "edge-65", 0x15, None);
    let respaced = fresh.replacen(r#",\"nonce\""#, r#", \"nonce\""#, 1);
    assert_ne!(fresh, respaced);
    r.add("whitespace changed after signing", REGISTER, NOW, &respaced);
    let mut reg = |name: &str, n, context, f: Box<dyn FnOnce(String) -> String>| {
        let body = resigned(&fresh, "bridge-65", context, n, f);
        r.add(name, REGISTER, NOW, &body);
    };
    let same = || Box::new(|p: String| p);
    reg("signed as a heartbeat", 0x21, BEAT, same());
    reg(
        "signed as a cloud answer",
        0x22,
        sig::CLOUD_REGISTER_CONTEXT,
        same(),
    );
    let (own, other) = (fingerprint("cloud-65"), fingerprint("other-cloud"));
    reg(
        "another cloud's key",
        0x23,
        REG,
        Box::new(swap(&own, &other)),
    );
    let ts = format!("\"ts\":{NOW}");
    let at = |ts: u64| format!("\"ts\":{ts}");
    reg("301 s old", 0x24, REG, Box::new(swap(&ts, &at(NOW - 301))));
    reg("ts of 2^53", 0x25, REG, Box::new(swap(&ts, &at(1 << 53))));
    let twice = format!("{ts},{ts}");
    reg("duplicate field", 0x26, REG, Box::new(swap(&ts, &twice)));
    let more = format!("{ts},\"listen_addr\":\"\"");
    reg("unknown field", 0x27, REG, Box::new(swap(&ts, &more)));
    let missing = format!("{ts},");
    reg("missing field", 0x28, REG, Box::new(swap(&missing, "")));
    reg(
        "array instead of an object",
        0x29,
        REG,
        Box::new(|p| format!("[{p}]")),
    );

    // ── Heartbeats ────────────────────────────────────────────────────────────
    r.cloud.queue("agent-1", 1, "Rotate", json!({}));
    r.cloud.queue("agent-1", 2, "Reboot", json!({"now": true}));
    r.cloud.queue("agent-1", 3, "Rotate", json!({"now": true}));
    r.cloud.queue("agent-2", 4, "Rotate", json!({}));
    let one = |session, seq, nonce| {
        heartbeat(Beat {
            bridge: "bridge-65",
            agent_id: "agent-1",
            session,
            seq,
            nonce,
            acks: &[],
            audit: None,
        })
    };
    let beat_65 = r.add(
        "heartbeat, ML-DSA-65",
        HEARTBEAT,
        NOW + 30,
        &one(0x11, 1, 0x31),
    );
    r.add("equal seq", HEARTBEAT, NOW + 30, &one(0x11, 1, 0x32));
    r.add("seq with a gap", HEARTBEAT, NOW + 30, &one(0x11, 5, 0x33));
    r.add("lower seq", HEARTBEAT, NOW + 30, &one(0x11, 4, 0x34));
    let again = register("bridge-65", "cloud-65", "edge-65", 0x16, None);
    r.add(
        "known key registers again without enrolment",
        REGISTER,
        NOW,
        &again,
    );
    r.add(
        "seq 1 in the new session",
        HEARTBEAT,
        NOW + 30,
        &one(0x16, 1, 0x35),
    );
    r.add("unknown session", HEARTBEAT, NOW, &one(0x77, 1, 0x36));
    let fresh = one(0x16, 2, 0x37);
    let lost = resigned(&fresh, "bridge-65", BEAT, 0x41, swap("agent-1", "agent-9"));
    r.add("unknown agent", HEARTBEAT, NOW, &lost);
    let crossed = resigned(&fresh, "bridge-65", REG, 0x42, |p| p);
    r.add(
        "heartbeat signed as a registration",
        HEARTBEAT,
        NOW,
        &crossed,
    );
    let stranger = resigned(&fresh, "bridge-65", BEAT, 0x43, swap("agent-1", "agent-2"));
    r.add("another agent's id", HEARTBEAT, NOW, &stranger);

    let done = [Ack {
        id: format!("{:032x}", 4),
        result: CommandResult::Done,
    }];
    let mut beat_87 = String::new();
    for (i, (name, acks, witness)) in [
        ("heartbeat, ML-DSA-87", &[][..], None),
        ("ack and first audit witness", &done, Some((2, 0xA0))),
        ("audit witness moves on", &[], Some((9, 0xA1))),
        ("audit witness goes back", &[], Some((8, 0xA1))),
        ("same seq, another head", &[], Some((9, 0xFF))),
    ]
    .into_iter()
    .enumerate()
    {
        let seq = i as u64 + 1;
        let body = heartbeat(Beat {
            bridge: "bridge-87",
            agent_id: "agent-2",
            session: 0x14,
            seq,
            nonce: 0x51 + i as u8,
            acks,
            audit: witness.map(|(seq, head)| AuditWitness {
                log_id: [0x1D; 16],
                seq,
                head: [head; 48],
            }),
        });
        let answer = r.add(name, HEARTBEAT, NOW + seq, &body);
        if i == 0 {
            beat_87 = answer;
        }
    }

    // ── Answers, for the bridge ───────────────────────────────────────────────
    const REG_ANSWER: &[u8] = sig::CLOUD_REGISTER_CONTEXT;
    const COMMANDS: &[u8] = sig::CLOUD_COMMAND_CONTEXT;
    let mut answers = Vec::new();
    let mut answer = |name: &str, to: (&str, u8, Option<&str>), body: &str, check: Option<&str>| {
        answers.push(json!({
            "name": name,
            "message": if to.2.is_some() { "heartbeat answer" } else { "register answer" },
            "cloud_key": to.0.replace("bridge", "cloud"),
            "expected_nonce": nonce(to.1),
            "expected_bridge_key": fingerprint(to.0),
            "expected_agent_id": to.2,
            "body": body,
            "accepted": check.is_none(),
            "failed_check": check,
        }));
    };
    let reg_65 = ("bridge-65", 0x11, None);
    let reg_87 = ("bridge-87", 0x14, None);
    let hb_65 = ("bridge-65", 0x31, Some("agent-1"));
    let hb_87 = ("bridge-87", 0x51, Some("agent-2"));
    answer("register answer, ML-DSA-65", reg_65, &register_65, None);
    answer("register answer, ML-DSA-87", reg_87, &register_87, None);
    answer(
        "heartbeat answer with a Rotate, an unknown type and a Rotate with arguments, ML-DSA-65",
        hb_65,
        &beat_65,
        None,
    );
    answer(
        "heartbeat answer with a Rotate, ML-DSA-87",
        hb_87,
        &beat_87,
        None,
    );
    let signature = Some("signature");
    answer(
        "register answer as a heartbeat answer",
        hb_65,
        &register_65,
        signature,
    );
    answer(
        "heartbeat answer as a register answer",
        reg_65,
        &beat_65,
        signature,
    );
    answer(
        "signed by another key",
        ("bridge-87", 0x11, None),
        &register_65,
        signature,
    );
    let previous = ("bridge-65", 0x12, None);
    answer(
        "answer to another request",
        previous,
        &register_65,
        Some("nonce"),
    );
    let flipped = nonce(0x11).replacen("11", "10", 1);
    let edited = |n, f: Box<dyn FnOnce(String) -> String>| {
        resigned(&register_65, "cloud-65", REG_ANSWER, n, f)
    };
    let body = edited(0x61, Box::new(swap(&nonce(0x11), &flipped)));
    answer("nonce with one bit flipped", reg_65, &body, Some("nonce"));
    let (a, b) = (fingerprint("bridge-65"), fingerprint("bridge-87"));
    let body = edited(0x62, Box::new(swap(&a, &b)));
    answer(
        "answer for another bridge with this nonce",
        reg_65,
        &body,
        Some("bridge_key"),
    );
    for (i, id) in ["../x", "", &"x".repeat(65)].into_iter().enumerate() {
        let id = format!("\"agent_id\":\"{id}\"");
        let body = edited(
            0x63 + i as u8,
            Box::new(swap("\"agent_id\":\"agent-1\"", &id)),
        );
        answer("bad agent_id", reg_65, &body, Some("agent_id"));
    }
    let payload = Some("payload");
    let ts = at(NOW + 2);
    for (i, (name, to)) in [
        ("duplicate field", format!("{ts},{ts}")),
        ("unknown field", format!("{ts},\"x\":1")),
        ("ts of 2^53", at(1 << 53)),
        ("ts as a string", "\"ts\":\"1\"".to_string()),
    ]
    .into_iter()
    .enumerate()
    {
        let body = edited(0x71 + i as u8, Box::new(swap(&ts, &to)));
        answer(name, reg_65, &body, payload);
    }
    let body = edited(0x75, Box::new(swap(&format!(",{ts}"), "")));
    answer("missing field", reg_65, &body, payload);
    let body = edited(0x76, Box::new(|p| format!("[{p}]")));
    answer("array instead of an object", reg_65, &body, payload);

    let edited =
        |n, f: Box<dyn FnOnce(String) -> String>| resigned(&beat_65, "cloud-65", COMMANDS, n, f);
    let list = |n: u32| -> Value {
        (0..n)
            .map(|i| json!({"id": format!("{i:032x}"), "type": "Rotate", "args": {}}))
            .collect()
    };
    let with_commands = |commands: Value| {
        Box::new(move |p: String| {
            let at = p.find("\"commands\":").unwrap();
            format!("{}\"commands\":{commands}}}", &p[..at])
        })
    };
    let body = edited(0x81, with_commands(list(16)));
    answer("16 commands", hb_65, &body, None);
    let body = edited(0x82, with_commands(list(17)));
    answer("17 commands", hb_65, &body, payload);
    let mut twice = list(1);
    twice
        .as_array_mut()
        .unwrap()
        .extend(list(1).as_array().unwrap().clone());
    let body = edited(0x83, with_commands(twice));
    answer("the same command twice", hb_65, &body, None);
    let body = edited(0x84, Box::new(swap("agent-1", "agent-2")));
    answer("answer for another agent", hb_65, &body, Some("agent_id"));

    let keys: Vec<Value> = KEYS
        .iter()
        .map(|(name, alg, seed)| {
            use base64::Engine as _;
            let file = keyfile::encode_verifying_key(&key(name).verifying_key());
            json!({
                "name": name,
                "algorithm": alg.name(),
                "seed": hex(&[*seed; 32]),
                "verifying_key_file": base64::engine::general_purpose::STANDARD.encode(file),
                "fingerprint": fingerprint(name),
            })
        })
        .collect();
    json!({
        "description": "Control-plane protocol v2. See latticeshield-bridge/CONTROL_PLANE.md, section Test vectors.",
        "keys": keys,
        "contexts": {
            "register request": "latticeshield-v2-bridge-register",
            "register answer": "latticeshield-v2-cloud-register",
            "heartbeat request": "latticeshield-v2-bridge-heartbeat",
            "heartbeat answer": "latticeshield-v2-cloud-command",
        },
        "enrolment": {"token": TOKEN, "token_id": reference_cloud::token_id(TOKEN)},
        "requests": r.requests,
        "answers": answers,
    })
}

/// The bridge and the reference cloud still produce the stored bytes.
#[test]
fn stored_vectors_are_what_the_code_produces() {
    let built = serde_json::to_string_pretty(&build()).unwrap() + "\n";
    if std::env::var_os("LATTICESHIELD_WRITE_VECTORS").is_some() {
        std::fs::write(PATH, &built).unwrap();
    }
    let stored = std::fs::read_to_string(PATH).unwrap();
    assert!(
        stored == built,
        "{PATH} differs from what the code produces"
    );
}

/// From the file alone: a cloud gives every request the stored verdict, and the bridge
/// gives every answer the stored one.
#[test]
fn stored_vectors_get_their_verdicts() {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap();
    let text = |v: &Value| v.as_str().unwrap().to_string();
    let keys: BTreeMap<String, SigningKey> = v["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| {
            let alg = SignatureAlgorithm::ALL
                .into_iter()
                .find(|a| k["algorithm"] == a.name())
                .unwrap();
            let seed = text(&k["seed"]);
            let seed = [u8::from_str_radix(&seed[..2], 16).unwrap(); 32];
            (text(&k["name"]), SigningKey::from_seed(alg, &seed).unwrap())
        })
        .collect();

    let own = |name: &str| {
        let key = &keys[name];
        SigningKey::from_seed(key.algorithm(), key.seed()).unwrap()
    };
    let cloud = Cloud::new(vec![own("cloud-65"), own("cloud-87")], None);
    cloud.add_token(v["enrolment"]["token"].as_str().unwrap(), false);
    let requests = v["requests"].as_array().unwrap();
    assert_eq!(requests.len(), 30);
    for r in requests {
        cloud.set_now(r["now"].as_u64().unwrap());
        let body = text(&r["body"]);
        let (verdict, _) = cloud.handle(r["path"].as_str().unwrap(), body.as_bytes());
        let verdict = verdict.map_or_else(|r| (r.0, json!(r.1)), |()| (200, json!(null)));
        let stored = (
            r["status"].as_u64().unwrap() as u16,
            r["failed_check"].clone(),
        );
        assert_eq!(verdict, stored, "{}", r["name"]);
        let alerts: usize = cloud.agents().values().map(|a| a.alerts.len()).sum();
        assert_eq!(r["alerts"], alerts, "{}", r["name"]);
    }

    let answers = v["answers"].as_array().unwrap();
    assert_eq!(answers.len(), 23);
    for a in answers {
        let (nonce, bridge_key) = (text(&a["expected_nonce"]), text(&a["expected_bridge_key"]));
        let expected = Expected {
            nonce: &nonce,
            bridge_key: &bridge_key,
        };
        let vk = keys[a["cloud_key"].as_str().unwrap()].verifying_key();
        let body = text(&a["body"]);
        let result = match a["expected_agent_id"].as_str() {
            None => messages::open_register_answer(body.as_bytes(), &vk, expected).map(drop),
            Some(id) => {
                messages::open_heartbeat_answer(body.as_bytes(), &vk, expected, id).map(drop)
            }
        };
        let wanted = match a["failed_check"].as_str() {
            None => {
                result.unwrap_or_else(|e| panic!("{}: {e}", a["name"]));
                assert_eq!(a["accepted"], true);
                continue;
            }
            Some("signature") => "the signature does not verify",
            Some("payload") => "malformed signed payload",
            Some("nonce") => "another nonce",
            Some("bridge_key") => "the key of another bridge",
            Some("agent_id") => "agent",
            Some(other) => panic!("unknown check {other}"),
        };
        assert_eq!(a["accepted"], false);
        let err = result.unwrap_err().to_string();
        assert!(err.contains(wanted), "{}: {err}", a["name"]);
    }
}
