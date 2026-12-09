//! Record layer built from protocol v2 traffic keys (T4.2c, L21): same record
//! format, nonce check, frame-type AAD and rotation trigger as v1, keys from the
//! v2 key schedule, rotation with the suite hash and v2 labels.
//!
//! `tests/vectors/v2_record_layer.json` is shared with the JS SDK; its expected
//! values come from `tests/vectors/gen_v2_record_layer.py` (independent of this
//! crate). The traffic keys are those of `tests/vectors/v2_key_schedule.json`.
use std::io::Cursor;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use latticeshield_crypto::handshake_v2::{
    server_respond, ClientConfig, ClientHandshake, ServerConfig, ServerNext, Session,
};
use latticeshield_crypto::schedule::{CombinerInput, KeySchedule};
use latticeshield_crypto::sig::SigningKey;
use latticeshield_crypto::suite::HashAlgorithm;
use latticeshield_crypto::suite::SuiteId;
use latticeshield_crypto::ChannelRole::{self, Client, Server};
use latticeshield_crypto::{EncryptedChannel, FrameError, FrameResult};
use rand_core::OsRng;
use sha2::{Sha256, Sha384};

const MAX: usize = 64 * 1024;
const R1: [u8; 32] = [0xA1; 32];
const R2: [u8; 32] = [0xB2; 32];
const R3: [u8; 32] = [0xC3; 32];
const S1: SuiteId = SuiteId::X25519MlKem768;
const S2: SuiteId = SuiteId::P384MlKem1024;
const SCHEDULE: &str = include_str!("vectors/v2_key_schedule.json");
const RECORDS: &str = include_str!("vectors/v2_record_layer.json");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// `"name": "value"` (or a bare number) inside one object of a flat JSON file.
fn get<'a>(obj: &'a str, name: &str) -> &'a str {
    let needle = format!("\"{name}\": ");
    let start = obj
        .find(&needle)
        .unwrap_or_else(|| panic!("missing {name}"))
        + needle.len();
    let rest = obj[start..].trim_start_matches('"');
    &rest[..rest.find(['"', ',', '}', '\n']).unwrap()]
}

/// The object of `doc` whose `suite_id` is `suite`.
fn suite_obj(doc: &str, suite: SuiteId) -> &str {
    let id = format!("\"suite_id\": \"{:04x}\"", suite.wire_id());
    let start = doc.find(&id).unwrap();
    let end = doc[start + 1..]
        .find("\"suite_id\"")
        .map_or(doc.len(), |e| start + 1 + e);
    &doc[start..end]
}

/// Key schedule of the `v2_key_schedule.json` inputs for `suite`.
fn schedule(suite: SuiteId) -> KeySchedule {
    let v = suite_obj(SCHEDULE, suite);
    let f = [
        "ecdh_shared_secret",
        "kem_shared_secret",
        "kem_ciphertext",
        "client_ecdh_public",
        "server_ecdh_public",
        "kem_encapsulation_key",
    ]
    .map(|n| unhex(get(v, n)));
    let input = CombinerInput {
        ecdh_shared_secret: &f[0],
        kem_shared_secret: &f[1],
        kem_ciphertext: &f[2],
        client_ecdh_public: &f[3],
        server_ecdh_public: &f[4],
        kem_encapsulation_key: &f[5],
    };
    let nonce = |n| unhex(get(v, n)).try_into().unwrap();
    KeySchedule::derive(
        suite,
        &input,
        &nonce("client_nonce"),
        &nonce("server_nonce"),
        &unhex(get(v, "transcript_hash")),
    )
    .unwrap()
}

fn ch(suite: SuiteId, role: ChannelRole) -> EncryptedChannel {
    let (c2s, s2c) = schedule(suite).into_traffic_keys();
    EncryptedChannel::new_v2(suite, role, c2s, s2c, MAX)
}
fn v1(role: ChannelRole) -> EncryptedChannel {
    EncryptedChannel::new(&[0x5A; 32], role, MAX)
}
fn other(role: ChannelRole) -> ChannelRole {
    if role == Client {
        Server
    } else {
        Client
    }
}
async fn wf(c: &mut EncryptedChannel, d: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    c.write_frame(&mut b, d).await.unwrap();
    b
}
async fn kr(c: &mut EncryptedChannel, n: &[u8; 32]) -> Vec<u8> {
    let mut b = Vec::new();
    c.send_key_rotate(&mut b, n).await.unwrap();
    b
}
async fn rd(c: &mut EncryptedChannel, w: &[u8]) -> Result<FrameResult, FrameError> {
    c.read_frame(&mut Cursor::new(w)).await
}
async fn data(c: &mut EncryptedChannel, w: &[u8]) -> Vec<u8> {
    match rd(c, w).await {
        Ok(FrameResult::Data(d)) => d,
        o => panic!("expected Data, got {o:?}"),
    }
}
async fn rot(c: &mut EncryptedChannel, w: &[u8]) -> [u8; 32] {
    match rd(c, w).await {
        Ok(FrameResult::KeyRotate(n)) => n,
        o => panic!("expected KeyRotate, got {o:?}"),
    }
}
fn seq_of(w: &[u8]) -> u64 {
    u64::from_be_bytes(w[5..13].try_into().unwrap())
}
fn epoch_of(w: &[u8]) -> u32 {
    u32::from_be_bytes(w[21..25].try_into().unwrap())
}
fn flip(w: &[u8], i: usize) -> Vec<u8> {
    let mut v = w.to_vec();
    v[i] ^= 0x04;
    v
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Aead,
    Nonce,
    Replay,
    InvalidOther,
    Io,
}
fn kind(e: &FrameError) -> Kind {
    match e {
        FrameError::AeadFailure => Kind::Aead,
        FrameError::Replay { .. } => Kind::Replay,
        FrameError::Invalid(m) if m.contains("nonce mismatch") => Kind::Nonce,
        FrameError::Invalid(_) => Kind::InvalidOther,
        FrameError::Io(_) => Kind::Io,
    }
}
async fn rejects(rx: &mut EncryptedChannel, w: &[u8]) -> Kind {
    kind(&rd(rx, w).await.expect_err("frame accepted"))
}

#[tokio::test]
async fn client_and_server_interoperate_in_both_directions_for_both_suites() {
    for suite in SuiteId::ALL {
        let (mut c, mut s) = (ch(suite, Client), ch(suite, Server));
        for i in 0..3u8 {
            let w = wf(&mut c, &[i; 5]).await;
            assert_eq!(data(&mut s, &w).await, [i; 5], "{suite:?}");
            let w = wf(&mut s, &[i | 0x80; 6]).await;
            assert_eq!(data(&mut c, &w).await, [i | 0x80; 6], "{suite:?}");
        }
    }
}

#[tokio::test]
async fn same_role_suite_mixup_and_v1_never_interoperate() {
    // Pairs that must never read each other's DATA or KEY_ROTATE frames, before
    // and after one rotation with the same nonce.
    for suite in SuiteId::ALL {
        let o = if suite == S1 { S2 } else { S1 };
        for role in [Client, Server] {
            let pairs = [
                ("same role", ch(suite, role), ch(suite, role)),
                ("other suite", ch(suite, role), ch(o, other(role))),
                ("v2 to v1", ch(suite, role), v1(other(role))),
                ("v1 to v2", v1(role), ch(suite, other(role))),
            ];
            for (what, mut a, mut b) in pairs {
                let tag = format!("{suite:?} {role:?} {what}");
                for _ in 0..2 {
                    let w = wf(&mut a, b"mixup").await;
                    assert_eq!(rejects(&mut b, &w).await, Kind::Aead, "{tag} DATA");
                    let k = kr(&mut a, &R1).await;
                    assert_eq!(rejects(&mut b, &k).await, Kind::Aead, "{tag} KR");
                    a.rotate_key(&R1);
                    b.rotate_key(&R1);
                }
            }
        }
    }
}

#[tokio::test]
async fn rotation_stays_in_sync_and_old_keys_no_longer_decrypt() {
    for suite in SuiteId::ALL {
        let (mut c, mut s) = (ch(suite, Client), ch(suite, Server));
        let mut seen = std::collections::HashSet::new();
        for (epoch, r) in [(0u32, R1), (1, R2), (2, R3), (3, R1)] {
            let old_c = wf(&mut c, b"same").await;
            assert_eq!(
                (seq_of(&old_c), epoch_of(&old_c)),
                (u64::from(epoch > 0), epoch)
            );
            assert!(seen.insert(old_c[25..].to_vec()), "c2s (key, nonce) reused");
            assert_eq!(data(&mut s, &old_c).await, b"same");
            let old_s = wf(&mut s, b"same").await;
            assert!(seen.insert(old_s[25..].to_vec()), "s2c (key, nonce) reused");
            assert_eq!(data(&mut c, &old_s).await, b"same");
            // Real flow: the server sends KEY_ROTATE and the client applies it.
            let k = kr(&mut s, &r).await;
            s.rotate_key(&r);
            let n = rot(&mut c, &k).await;
            c.rotate_key(&n);
            // Previous-epoch frames: rejected by the nonce check, and under the
            // new epoch's nonce the old key no longer authenticates.
            for (rx, old) in [(&mut s, &old_c), (&mut c, &old_s)] {
                assert_eq!(rejects(rx, old).await, Kind::Nonce, "{suite:?}");
                let mut rew = old.clone();
                rew[21..25].copy_from_slice(&(epoch + 1).to_be_bytes());
                assert_eq!(rejects(rx, &rew).await, Kind::Aead, "{suite:?}");
            }
            let w = wf(&mut c, b"after").await;
            assert_eq!((seq_of(&w), epoch_of(&w)), (0, epoch + 1));
            assert_eq!(data(&mut s, &w).await, b"after");
            let w = wf(&mut s, b"after").await;
            assert_eq!(data(&mut c, &w).await, b"after");
        }
    }
}

struct Sc {
    client: EncryptedChannel,
    server: EncryptedChannel,
    old_c2s_delivered: Vec<u8>,
    old_s2c_delivered: Vec<u8>,
    old_c2s_inflight: Vec<u8>,
    old_s2c_inflight: Vec<u8>,
    old_kr: Vec<u8>,
    /// Epoch-1 frames already delivered: seq 0 and seq 1 of each direction.
    c2s_e1: Vec<Vec<u8>>,
    s2c_e1: Vec<Vec<u8>>,
}

/// Same scenario as tests/record_layer_adversarial.rs for a v2 channel: 3 frames
/// each way, one wire rotation (R1), 2 frames each way.
async fn scenario(suite: SuiteId) -> Sc {
    let (mut c, mut s) = (ch(suite, Client), ch(suite, Server));
    let (mut dc, mut ds) = (Vec::new(), Vec::new());
    for i in 0..3u8 {
        dc = wf(&mut c, &[i; 9]).await;
        assert_eq!(data(&mut s, &dc).await, [i; 9]);
        ds = wf(&mut s, &[i | 0x80; 7]).await;
        assert_eq!(data(&mut c, &ds).await, [i | 0x80; 7]);
    }
    let fc = wf(&mut c, b"c2s in flight at rotation").await;
    let fs = wf(&mut s, b"s2c withheld at rotation").await;
    let k = kr(&mut s, &R1).await;
    s.rotate_key(&R1);
    let n = rot(&mut c, &k).await;
    c.rotate_key(&n);
    let (mut c2s_e1, mut s2c_e1) = (Vec::new(), Vec::new());
    for i in 0..2u8 {
        let w = wf(&mut c, &[i | 0x10; 9]).await;
        assert_eq!(data(&mut s, &w).await, [i | 0x10; 9]);
        c2s_e1.push(w);
        let w = wf(&mut s, &[i | 0x90; 7]).await;
        assert_eq!(data(&mut c, &w).await, [i | 0x90; 7]);
        s2c_e1.push(w);
    }
    Sc {
        client: c,
        server: s,
        old_c2s_delivered: dc,
        old_s2c_delivered: ds,
        old_c2s_inflight: fc,
        old_s2c_inflight: fs,
        old_kr: k,
        c2s_e1,
        s2c_e1,
    }
}

async fn recv_state(c: &mut EncryptedChannel) -> Option<u64> {
    let mut h = vec![0x01, 0, 0, 0, 16];
    h.extend_from_slice(&0u64.to_be_bytes());
    match rd(c, &h).await {
        Err(FrameError::Replay { last_seen, .. }) => Some(last_seen),
        Err(FrameError::Io(_)) => None,
        o => panic!("unexpected {o:?}"),
    }
}

/// `v` saw a rejected frame, `c` did not; `pv`/`pc` are their peers in identical state.
async fn assert_same_state(
    tag: &str,
    v: &mut EncryptedChannel,
    pv: &mut EncryptedChannel,
    c: &mut EncryptedChannel,
    pc: &mut EncryptedChannel,
) {
    assert_eq!(recv_state(v).await, recv_state(c).await, "{tag}: recv_seq");
    let (a, b) = (wf(v, b"state probe").await, wf(c, b"state probe").await);
    assert_eq!(a, b, "{tag}: send_seq / epoch / send key changed");
    assert_eq!(data(pv, &a).await, b"state probe", "{tag}");
    assert_eq!(data(pc, &b).await, b"state probe", "{tag}");
    let (x, y) = (wf(pv, b"peer probe").await, wf(pc, b"peer probe").await);
    assert_eq!(x, y, "{tag}");
    assert_eq!(data(v, &x).await, b"peer probe", "{tag}: recv key / epoch");
    assert_eq!(data(c, &y).await, b"peer probe", "{tag}");
    let k = kr(pv, &R3).await;
    assert_eq!(rot(v, &k).await, R3, "{tag}: key_rotate_recv_seq");
    let k = kr(v, &R3).await;
    assert_eq!(rot(pv, &k).await, R3, "{tag}: key_rotate_send_seq");
    let k = kr(pc, &R3).await;
    assert_eq!(rot(c, &k).await, R3, "{tag}");
    let k = kr(c, &R3).await;
    assert_eq!(rot(pc, &k).await, R3, "{tag}");
}

#[tokio::test]
async fn replayed_reordered_and_flipped_records_are_rejected_without_state_change() {
    for suite in SuiteId::ALL {
        let mut t = scenario(suite).await;
        let next_c2s = wf(&mut t.client, b"legit next c2s").await;
        let next_s2c = wf(&mut t.server, b"legit next s2c").await;
        let kr_by_server = kr(&mut t.server, &R2).await;
        let kr_by_client = kr(&mut t.client, &R2).await;
        assert_eq!((seq_of(&next_c2s), epoch_of(&next_c2s)), (2, 1));

        let mut attacks: Vec<(String, bool, Vec<u8>, Kind)> = Vec::new();
        for sv in [true, false] {
            let (legit, own, own_kr, legit_kr, old_fly, old_del, e1) = if sv {
                (
                    &next_c2s,
                    &next_s2c,
                    &kr_by_server,
                    &kr_by_client,
                    &t.old_c2s_inflight,
                    &t.old_c2s_delivered,
                    &t.c2s_e1,
                )
            } else {
                (
                    &next_s2c,
                    &next_c2s,
                    &kr_by_client,
                    &kr_by_server,
                    &t.old_s2c_inflight,
                    &t.old_s2c_delivered,
                    &t.s2c_e1,
                )
            };
            let mut a = |n: &str, w: Vec<u8>, k: Kind| attacks.push((n.to_string(), sv, w, k));
            a(
                "replay of the last delivered record",
                e1[1].clone(),
                Kind::Replay,
            );
            a(
                "reordered: older record of the epoch",
                e1[0].clone(),
                Kind::Replay,
            );
            a("reflected DATA", own.clone(), Kind::Aead);
            a("reflected KEY_ROTATE", own_kr.clone(), Kind::Aead);
            a("epoch-0 undelivered frame", old_fly.clone(), Kind::Nonce);
            a("epoch-0 delivered frame", old_del.clone(), Kind::Nonce);
            let mut rew = old_fly.clone();
            rew[21..25].copy_from_slice(&1u32.to_be_bytes());
            a("epoch-0 frame, epoch bytes rewritten", rew, Kind::Aead);
            for i in 0..12 {
                a(
                    &format!("nonce byte {i} flipped"),
                    flip(legit, 13 + i),
                    Kind::Nonce,
                );
            }
            a("seq flipped only", flip(legit, 12), Kind::Nonce);
            a(
                "seq and nonce rewritten",
                flip(&flip(legit, 12), 20),
                Kind::Aead,
            );
            a("ciphertext bit flipped", flip(legit, 25), Kind::Aead);
            a("tag bit flipped", flip(legit, legit.len() - 1), Kind::Aead);
            a(
                "truncated frame",
                legit[..legit.len() - 1].to_vec(),
                Kind::Io,
            );
            let mut big = vec![0x01];
            big.extend_from_slice(&((MAX + 17) as u32).to_be_bytes());
            a("len above max", big, Kind::InvalidOther);
            a("unknown frame type", vec![0x03], Kind::InvalidOther);
            a("epoch-0 KEY_ROTATE replayed", t.old_kr.clone(), Kind::Aead);
            a(
                "KEY_ROTATE nonce bit flipped",
                flip(legit_kr, 1),
                Kind::Aead,
            );
            a("KEY_ROTATE tag bit flipped", flip(legit_kr, 60), Kind::Aead);
        }
        let total = attacks.len();
        for (name, sv, bytes, want) in attacks {
            let mut v = scenario(suite).await;
            let mut c = scenario(suite).await;
            let tag = format!(
                "{suite:?} {} victim: {name}",
                if sv { "server" } else { "client" }
            );
            let (victim, peer, ctl, ctl_peer) = if sv {
                (&mut v.server, &mut v.client, &mut c.server, &mut c.client)
            } else {
                (&mut v.client, &mut v.server, &mut c.client, &mut c.server)
            };
            assert_eq!(rejects(victim, &bytes).await, want, "{tag}");
            assert_same_state(&tag, victim, peer, ctl, ctl_peer).await;
        }
        assert!(total > 50, "attack list shrank: {total}");
    }
}

#[tokio::test]
async fn shared_vectors_are_reproduced() {
    for suite in SuiteId::ALL {
        let v = suite_obj(RECORDS, suite);
        let ks = schedule(suite);
        assert_eq!(
            ks.client_to_server().as_bytes()[..],
            unhex(get(v, "traffic_key_c2s"))
        );
        assert_eq!(
            ks.server_to_client().as_bytes()[..],
            unhex(get(v, "traffic_key_s2c"))
        );
        let nonce: [u8; 32] = unhex(get(v, "rotation_nonce")).try_into().unwrap();
        let (mut c, mut s) = (ch(suite, Client), ch(suite, Server));
        let mut epoch = 0;
        let records: Vec<&str> = v.split("\"dir\": ").skip(1).collect();
        assert_eq!(records.len(), 6, "{suite:?}");
        for r in records {
            let r = &format!("\"dir\": {r}");
            let e: u32 = get(r, "epoch").parse().unwrap();
            if e != epoch {
                c.rotate_key(&nonce);
                s.rotate_key(&nonce);
                epoch = e;
            }
            let (pt, rec) = (unhex(get(r, "plaintext")), unhex(get(r, "record")));
            let (tx, rx) = match get(r, "dir") {
                "c2s" => (&mut c, &mut s),
                _ => (&mut s, &mut c),
            };
            assert_eq!(wf(tx, &pt).await, rec, "{suite:?} {r}");
            assert_eq!(seq_of(&rec), get(r, "seq").parse::<u64>().unwrap());
            assert_eq!(data(rx, &rec).await, pt);
        }
        assert_eq!(epoch, 1);
        // Rotation fields, checked independently of the channel: the info text is
        // the documented label, the rotated key is HKDF(suite hash, ikm = traffic key,
        // salt = nonce, info = label || suite id), and every epoch-1 record of its
        // direction (equal to what the channel wrote) opens under it with AES-GCM.
        for dir in ["c2s", "s2c"] {
            let label = get(v, &format!("rotation_info_{dir}"));
            assert_eq!(label, format!("latticeshield-v2 key rotation {dir}"));
            let ikm = unhex(get(v, &format!("traffic_key_{dir}")));
            let info = [label.as_bytes(), &suite.to_wire_bytes()].concat();
            let mut want = [0u8; 32];
            match suite.params().hash {
                HashAlgorithm::Sha256 => {
                    Hkdf::<Sha256>::new(Some(&nonce), &ikm).expand(&info, &mut want)
                }
                HashAlgorithm::Sha384 => {
                    Hkdf::<Sha384>::new(Some(&nonce), &ikm).expand(&info, &mut want)
                }
            }
            .unwrap();
            let rotated = unhex(get(v, &format!("rotated_key_{dir}")));
            assert_eq!(rotated, want, "{suite:?} {dir}");
            let gcm = Aes256Gcm::new_from_slice(&rotated).unwrap();
            let mut opened = 0;
            for r in v
                .split("\"dir\": ")
                .skip(1)
                .map(|r| format!("\"dir\": {r}"))
            {
                if get(&r, "dir") != dir || get(&r, "epoch") != "1" {
                    continue;
                }
                let rec = unhex(get(&r, "record"));
                let aad = [&[0x01u8][..], &rec[5..13]].concat();
                let pt = gcm
                    .decrypt(
                        Nonce::from_slice(&rec[13..25]),
                        Payload {
                            msg: &rec[25..],
                            aad: &aad,
                        },
                    )
                    .unwrap();
                assert_eq!(pt, unhex(get(&r, "plaintext")));
                opened += 1;
            }
            assert_eq!(opened, 1, "{suite:?} {dir}");
        }
    }
}

#[tokio::test]
async fn dropped_key_rotate_breaks_both_directions() {
    for suite in SuiteId::ALL {
        let (mut c, mut s) = (ch(suite, Client), ch(suite, Server));
        let _lost = kr(&mut s, &R1).await;
        s.rotate_key(&R1);
        let w = wf(&mut s, b"s2c").await;
        assert_eq!(rejects(&mut c, &w).await, Kind::Nonce, "{suite:?}");
        let w = wf(&mut c, b"c2s").await;
        assert_eq!(rejects(&mut s, &w).await, Kind::Nonce, "{suite:?}");
    }
}

#[tokio::test]
async fn twenty_rotations_initiated_by_each_side_stay_in_sync() {
    for suite in SuiteId::ALL {
        let (mut c, mut s) = (ch(suite, Client), ch(suite, Server));
        for i in 0..20u8 {
            let w = wf(&mut c, &[i]).await;
            assert_eq!(data(&mut s, &w).await, [i]);
            let n = [i; 32];
            let (a, b) = if i % 2 == 0 {
                (&mut s, &mut c)
            } else {
                (&mut c, &mut s)
            };
            let w = wf(a, b"before").await;
            let k = kr(a, &n).await;
            a.rotate_key(&n);
            assert_eq!(data(b, &w).await, b"before");
            assert_eq!(rot(b, &k).await, n);
            b.rotate_key(&n);
            let w = wf(&mut s, &[i, i]).await;
            assert_eq!(data(&mut c, &w).await, [i, i]);
            assert_eq!(epoch_of(&w), u32::from(i) + 1);
        }
    }
}

/// The suite is bound through the keys (the schedule's info) and the rotation
/// hash, not per record: equal key bytes under two suites interoperate until
/// the first rotation.
#[tokio::test]
async fn different_suites_with_equal_key_bytes_diverge_at_rotation() {
    let same = |suite, role| {
        let (c2s, s2c) = schedule(S1).into_traffic_keys();
        EncryptedChannel::new_v2(suite, role, c2s, s2c, MAX)
    };
    let (mut a, mut b) = (same(S1, Client), same(S2, Server));
    let w = wf(&mut a, b"x").await;
    assert_eq!(data(&mut b, &w).await, b"x");
    let w = wf(&mut b, b"y").await;
    assert_eq!(data(&mut a, &w).await, b"y");
    a.rotate_key(&R1);
    b.rotate_key(&R1);
    let w = wf(&mut a, b"x").await;
    assert_eq!(rejects(&mut b, &w).await, Kind::Aead);
    let w = wf(&mut b, b"y").await;
    assert_eq!(rejects(&mut a, &w).await, Kind::Aead);
}

/// Full v2 handshake, then channels from both sessions in both directions.
#[tokio::test]
async fn channels_from_a_full_handshake_exchange_records() {
    for suite in SuiteId::ALL {
        for auth in [false, true] {
            let a = suite.params().signature;
            let (sk, ck) = (
                SigningKey::from_seed(a, &[1; 32]).unwrap(),
                SigningKey::from_seed(a, &[2; 32]).unwrap(),
            );
            let accepted = auth.then(|| vec![ck.verifying_key()]);
            let c = ClientConfig::new(vec![suite], sk.verifying_key(), Some(ck)).unwrap();
            let s = ServerConfig::new(vec![suite], sk, accepted).unwrap();
            let (hs, m1) = ClientHandshake::start(&c, &mut OsRng).unwrap();
            let resp = server_respond(&s, &m1, &mut OsRng).unwrap();
            let fin = hs.finish(&resp.server_hello, &mut OsRng).unwrap();
            let server = match resp.next {
                ServerNext::Done(x) => x,
                ServerNext::AwaitClientAuth(st) => st.finish(&fin.client_auth.unwrap()).unwrap(),
            };
            let channel = |x: Session| {
                let (suite, role) = (x.suite(), x.role());
                let (c2s, s2c) = x.into_traffic_keys();
                EncryptedChannel::new_v2(suite, role, c2s, s2c, MAX)
            };
            let (mut cc, mut sc) = (channel(fin.session), channel(server));
            for i in 0..2u8 {
                let w = wf(&mut cc, &[i; 3]).await;
                assert_eq!(data(&mut sc, &w).await, [i; 3], "{suite:?} {auth}");
                let w = wf(&mut sc, &[!i; 4]).await;
                assert_eq!(data(&mut cc, &w).await, [!i; 4], "{suite:?} {auth}");
            }
            let k = kr(&mut sc, &R2).await;
            sc.rotate_key(&R2);
            let n = rot(&mut cc, &k).await;
            cc.rotate_key(&n);
            let w = wf(&mut cc, b"rotated").await;
            assert_eq!(data(&mut sc, &w).await, b"rotated");
        }
    }
}
