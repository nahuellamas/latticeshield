//! Regression tests from the independent verification of control-plane protocol v2
//! (`CONTROL_PLANE.md`, spec S3). They use only the public message functions and sign
//! with their own cloud key, so they do not depend on `tests/reference_cloud`.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE};
use base64::Engine as _;
use latticeshield_bridge::control_plane::messages::{
    open_heartbeat_answer, open_register_answer, Expected,
};
use latticeshield_crypto::keyfile;
use latticeshield_crypto::sig::{self, SigningKey};
use latticeshield_crypto::suite::SignatureAlgorithm::{self, MlDsa65, MlDsa87};

const NONCE: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const AGENT: &str = "agent-1";

fn key(alg: SignatureAlgorithm, seed: u8) -> SigningKey {
    SigningKey::from_seed(alg, &[seed; 32]).unwrap()
}

/// `{"signed_payload","signature"}` over `payload`, the signature written by `encode`.
fn envelope_with(
    payload: &str,
    cloud: &SigningKey,
    context: &[u8],
    encode: impl Fn(&[u8]) -> String,
) -> String {
    let signature = sig::sign(cloud, payload.as_bytes(), context, &mut rand_core::OsRng).unwrap();
    serde_json::json!({ "signed_payload": payload, "signature": encode(signature.as_bytes()) })
        .to_string()
}

fn envelope(payload: &str, cloud: &SigningKey, context: &[u8]) -> String {
    envelope_with(payload, cloud, context, |s| STANDARD.encode(s))
}

struct Fixture {
    cloud: SigningKey,
    bridge_key: String,
}

impl Fixture {
    fn new(cloud_alg: SignatureAlgorithm) -> Self {
        Self {
            cloud: key(cloud_alg, 0xC1),
            bridge_key: keyfile::fingerprint(&key(MlDsa87, 0xB1).verifying_key()),
        }
    }
    fn heartbeat_payload(&self, commands: &str) -> String {
        format!(
            r#"{{"agent_id":"{AGENT}","bridge_key":"{}","nonce":"{NONCE}","ts":1,"commands":{commands}}}"#,
            self.bridge_key
        )
    }
    fn register_payload(&self) -> String {
        format!(
            r#"{{"agent_id":"{AGENT}","bridge_key":"{}","nonce":"{NONCE}","ts":1}}"#,
            self.bridge_key
        )
    }
    fn heartbeat(&self, body: &str) -> Result<usize, String> {
        let expected = Expected {
            nonce: NONCE,
            bridge_key: &self.bridge_key,
        };
        open_heartbeat_answer(
            body.as_bytes(),
            &self.cloud.verifying_key(),
            expected,
            AGENT,
        )
        .map(|a| a.commands.len())
        .map_err(|e| format!("{e:#}"))
    }
    fn register(&self, body: &str) -> Result<String, String> {
        let expected = Expected {
            nonce: NONCE,
            bridge_key: &self.bridge_key,
        };
        open_register_answer(body.as_bytes(), &self.cloud.verifying_key(), expected)
            .map(|a| a.agent_id)
            .map_err(|e| format!("{e:#}"))
    }
}

const ROTATE: &str = r#"[{"id":"000000000000000000000000000000aa","type":"Rotate","args":{}}]"#;
const BAD_SIGNATURE: &str = "the signature does not verify";

/// CONTROL_PLANE.md 2.3: base64 is the standard alphabet, with padding, without line
/// breaks. An ML-DSA-87 signature (4627 bytes) needs padding, so every form differs.
#[test]
fn a_signature_must_be_padded_standard_base64() {
    let f = Fixture::new(MlDsa87);
    let payload = f.heartbeat_payload(ROTATE);
    let ctx = sig::CLOUD_COMMAND_CONTEXT;
    assert_eq!(f.heartbeat(&envelope(&payload, &f.cloud, ctx)), Ok(1));

    let unpadded = envelope_with(&payload, &f.cloud, ctx, |s| STANDARD_NO_PAD.encode(s));
    assert!(f.heartbeat(&unpadded).unwrap_err().contains(BAD_SIGNATURE));

    let url_safe = envelope_with(&payload, &f.cloud, ctx, |s| {
        let text = URL_SAFE.encode(s);
        assert!(text.contains('-') || text.contains('_'));
        text
    });
    assert!(f.heartbeat(&url_safe).unwrap_err().contains(BAD_SIGNATURE));

    let broken_line = envelope_with(&payload, &f.cloud, ctx, |s| {
        let mut text = STANDARD.encode(s);
        text.insert(76, '\n');
        text
    });
    assert!(f
        .heartbeat(&broken_line)
        .unwrap_err()
        .contains(BAD_SIGNATURE));

    let longer = envelope_with(&payload, &f.cloud, ctx, |s| {
        STANDARD.encode([s, &[0u8][..]].concat())
    });
    assert!(f.heartbeat(&longer).unwrap_err().contains(BAD_SIGNATURE));
}

/// CONTROL_PLANE.md 2.1: one context per message type. A genuine signature of the pinned
/// key under any other context of the product, or under none, opens nothing.
#[test]
fn a_signature_under_any_other_context_opens_nothing() {
    for alg in [MlDsa65, MlDsa87] {
        let f = Fixture::new(alg);
        let contexts: [&[u8]; 8] = [
            sig::CLOUD_COMMAND_CONTEXT,
            sig::CLOUD_REGISTER_CONTEXT,
            sig::BRIDGE_REGISTER_CONTEXT,
            sig::BRIDGE_HEARTBEAT_CONTEXT,
            sig::SERVER_HELLO_CONTEXT,
            sig::CLIENT_AUTH_CONTEXT,
            sig::RELEASE_CONTEXT,
            b"",
        ];
        for ctx in contexts {
            let heartbeat = f.heartbeat(&envelope(&f.heartbeat_payload(ROTATE), &f.cloud, ctx));
            let register = f.register(&envelope(&f.register_payload(), &f.cloud, ctx));
            assert_eq!(
                heartbeat.is_ok(),
                ctx == sig::CLOUD_COMMAND_CONTEXT,
                "{ctx:?}"
            );
            assert_eq!(
                register.is_ok(),
                ctx == sig::CLOUD_REGISTER_CONTEXT,
                "{ctx:?}"
            );
            // A register-shaped payload never passes as a heartbeat answer, whatever signs it.
            assert!(f
                .heartbeat(&envelope(&f.register_payload(), &f.cloud, ctx))
                .is_err());
            assert!(f
                .register(&envelope(&f.heartbeat_payload(ROTATE), &f.cloud, ctx))
                .is_err());
        }
    }
}

/// CONTROL_PLANE.md 2.3: a body followed by more data is refused. What this pins beyond
/// the text: JSON whitespace after the envelope is not "more data", a byte-order mark is.
#[test]
fn nothing_but_json_whitespace_may_surround_the_envelope() {
    let f = Fixture::new(MlDsa65);
    let good = envelope(
        &f.heartbeat_payload(ROTATE),
        &f.cloud,
        sig::CLOUD_COMMAND_CONTEXT,
    );
    assert_eq!(f.heartbeat(&good), Ok(1));
    assert_eq!(f.heartbeat(&format!("{good} \r\n\t")), Ok(1));
    for spoiled in [
        format!("{good}x"),
        format!("{good}{{}}"),
        format!("{good}{good}"),
        format!("{good}\0"),
        format!("\u{feff}{good}"),
        format!("[{good}]"),
    ] {
        let err = f.heartbeat(&spoiled).unwrap_err();
        assert!(err.starts_with("malformed envelope"), "{err}");
    }
    // The same inside the signature: trailing data in the signed payload.
    for tail in ["x", "{}", "]"] {
        let payload = f.heartbeat_payload(ROTATE) + tail;
        let err = f
            .heartbeat(&envelope(&payload, &f.cloud, sig::CLOUD_COMMAND_CONTEXT))
            .unwrap_err();
        assert!(err.starts_with("malformed signed payload"), "{err}");
    }
}

/// CONTROL_PLANE.md 4.4 and 2.3: limits of a command, and strictness of every object
/// inside the payload; only the names inside `args` are not checked.
#[test]
fn one_bad_command_spoils_the_whole_answer() {
    let f = Fixture::new(MlDsa65);
    let open = |commands: &str| {
        f.heartbeat(&envelope(
            &f.heartbeat_payload(commands),
            &f.cloud,
            sig::CLOUD_COMMAND_CONTEXT,
        ))
    };
    let command = |i: usize| format!(r#"{{"id":"{i:032x}","type":"Rotate","args":{{}}}}"#);
    let list = |n: usize| format!("[{}]", (0..n).map(command).collect::<Vec<_>>().join(","));
    assert_eq!(open(&list(16)), Ok(16));
    assert!(open(&list(17)).is_err());

    let id = "000000000000000000000000000000aa";
    let with = |rest: &str| format!(r#"[{},{{{rest}}}]"#, command(1));
    assert_eq!(
        open(&with(&format!(
            r#""id":"{id}","type":"{}","args":{{}}"#,
            "T".repeat(64)
        ))),
        Ok(2)
    );
    assert_eq!(
        open(&with(&format!(
            r#""id":"{id}","type":"X","args":{{"a":1,"a":2}}"#
        ))),
        Ok(2)
    );
    for bad in [
        format!(r#""id":"{id}","type":"{}","args":{{}}"#, "T".repeat(65)),
        format!(r#""id":"{id}","type":"","args":{{}}"#),
        format!(
            r#""id":"{}","type":"Rotate","args":{{}}"#,
            id.to_uppercase()
        ),
        format!(r#""id":"{}","type":"Rotate","args":{{}}"#, &id[1..]),
        format!(r#""id":"{id}","type":"Rotate","args":[]"#),
        format!(r#""id":"{id}","type":"Rotate","args":null"#),
        format!(r#""id":"{id}","type":"Rotate""#),
        format!(r#""id":"{id}","type":"Rotate","args":{{}},"x":1"#),
        format!(r#""id":"{id}","id":"{id}","type":"Rotate","args":{{}}"#),
        format!(r#""id":"{id}","type":"Rotate","type":"Rotate","args":{{}}"#),
    ] {
        let err = open(&with(&bad)).unwrap_err();
        assert!(err.starts_with("malformed signed payload"), "{bad}: {err}");
    }
}

/// An error may quote the sender's bytes: at most 200 characters, escaped, so an
/// unsigned body can neither add log lines nor colour them nor flood the log.
#[test]
fn an_error_quotes_little_of_the_body_and_escapes_it() {
    let f = Fixture::new(MlDsa65);
    let name = format!(
        "x\\n2027-01-01T00:00:00Z  INFO registered with control plane\\u001b[2J{}",
        "Q".repeat(10_000)
    );
    let unsigned = format!(r#"{{"{name}":0}}"#);
    let signed = envelope(
        &format!(r#"{{"{name}":0}}"#),
        &f.cloud,
        sig::CLOUD_COMMAND_CONTEXT,
    );
    for body in [unsigned, signed] {
        for err in [
            f.heartbeat(&body).unwrap_err(),
            f.register(&body).unwrap_err(),
        ] {
            assert!(err.len() < 300, "{} bytes", err.len());
            assert!(!err.contains('\n') && !err.contains('\u{1b}'), "{err:?}");
        }
    }
}
