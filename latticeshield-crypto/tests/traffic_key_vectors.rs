//! Cross-implementation vectors for the per-direction traffic keys.
//!
//! `tests/vectors/traffic_keys.json` is shared with `latticeshield-js/tests/traffic-vectors.test.ts`;
//! both implementations must reproduce it byte for byte.

use std::io::Cursor;

use latticeshield_crypto::{traffic_keys, ChannelRole, EncryptedChannel, FrameResult};

const VECTORS: &str = include_str!("vectors/traffic_keys.json");

/// Reads a string field from the flat vectors JSON (no serde in this crate).
fn field(name: &str) -> Vec<u8> {
    let needle = format!("\"{name}\": \"");
    let start = VECTORS
        .find(&needle)
        .unwrap_or_else(|| panic!("missing {name}"))
        + needle.len();
    let end = start + VECTORS[start..].find('"').unwrap();
    let hex = &VECTORS[start..end];
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn key32(name: &str) -> [u8; 32] {
    field(name).try_into().unwrap()
}

async fn frame0(ch: &mut EncryptedChannel, pt: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    ch.write_frame(&mut buf, pt).await.unwrap();
    buf
}

async fn decrypt(ch: &mut EncryptedChannel, wire: Vec<u8>) -> Vec<u8> {
    match ch.read_frame(&mut Cursor::new(wire)).await.unwrap() {
        FrameResult::Data(d) => d,
        FrameResult::KeyRotate(_) => panic!("expected Data"),
    }
}

#[test]
fn session_key_derives_both_traffic_keys() {
    let (c2s, s2c) = traffic_keys(&key32("session_key"));
    assert_eq!(*c2s, key32("traffic_key_c2s"));
    assert_eq!(*s2c, key32("traffic_key_s2c"));
}

#[tokio::test]
async fn frame0_each_direction_before_and_after_one_rotation() {
    let sk = key32("session_key");
    let pt = field("plaintext");
    let mut client = EncryptedChannel::new(&sk, ChannelRole::Client, 64 * 1024);
    let mut server = EncryptedChannel::new(&sk, ChannelRole::Server, 64 * 1024);

    assert_eq!(frame0(&mut client, &pt).await, field("frame0_c2s_epoch0"));
    assert_eq!(frame0(&mut server, &pt).await, field("frame0_s2c_epoch0"));
    assert_eq!(decrypt(&mut server, field("frame0_c2s_epoch0")).await, pt);
    assert_eq!(decrypt(&mut client, field("frame0_s2c_epoch0")).await, pt);

    let nonce = key32("rotation_nonce");
    client.rotate_key(&nonce);
    server.rotate_key(&nonce);

    assert_eq!(frame0(&mut client, &pt).await, field("frame0_c2s_epoch1"));
    assert_eq!(frame0(&mut server, &pt).await, field("frame0_s2c_epoch1"));
    assert_eq!(decrypt(&mut server, field("frame0_c2s_epoch1")).await, pt);
    assert_eq!(decrypt(&mut client, field("frame0_s2c_epoch1")).await, pt);
}
