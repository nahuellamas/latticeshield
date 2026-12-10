//! Adversarial record-layer tests through the public API: rejected frames leave the
//! channel state unchanged, roles never interoperate with themselves, and rotation keeps
//! both directions in step. Also checks the committed Rust/JS interop transcript.
use std::io::Cursor;

use latticeshield_crypto::ChannelRole::{self, Client, Server};
use latticeshield_crypto::{EncryptedChannel, FrameError, FrameResult};

const SK: [u8; 32] = [0x5A; 32];
const MAX: usize = 64 * 1024;
const R1: [u8; 32] = [0xA1; 32];
const R2: [u8; 32] = [0xB2; 32];
const R3: [u8; 32] = [0xC3; 32];

fn ch(role: ChannelRole) -> EncryptedChannel {
    EncryptedChannel::new(&SK, role, MAX)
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
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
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
        FrameError::SequenceGap { .. } => Kind::InvalidOther,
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
}

/// 3 frames each way, one wire rotation (R1), 2 frames each way.
/// End state: epoch 1, send_seq 2, recv_seq 1; server sent 1 KEY_ROTATE, client received 1.
async fn scenario() -> Sc {
    let (mut c, mut s) = (ch(Client), ch(Server));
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
    assert_eq!(n, R1);
    c.rotate_key(&n);
    for i in 0..2u8 {
        let w = wf(&mut c, &[i | 0x10; 9]).await;
        assert_eq!(data(&mut s, &w).await, [i | 0x10; 9]);
        let w = wf(&mut s, &[i | 0x90; 7]).await;
        assert_eq!(data(&mut c, &w).await, [i | 0x90; 7]);
    }
    Sc {
        client: c,
        server: s,
        old_c2s_delivered: dc,
        old_s2c_delivered: ds,
        old_c2s_inflight: fc,
        old_s2c_inflight: fs,
        old_kr: k,
    }
}

/// (recv_initialized, recv_seq) read through the Replay error without changing state.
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
async fn every_rejected_frame_leaves_channel_state_unchanged() {
    let mut t = scenario().await;
    let next_c2s = wf(&mut t.client, b"legit next c2s").await;
    let next_s2c = wf(&mut t.server, b"legit next s2c").await;
    let kr_by_server = kr(&mut t.server, &R2).await;
    let kr_by_client = kr(&mut t.client, &R2).await;
    assert_eq!((seq_of(&next_c2s), epoch_of(&next_c2s)), (2, 1));
    assert_eq!(next_c2s[..25], next_s2c[..25], "same header both ways");
    assert_ne!(next_c2s[25..], next_s2c[25..]);

    let mut attacks: Vec<(String, bool, Vec<u8>, Kind)> = Vec::new();
    for sv in [true, false] {
        let (legit, own, own_kr, legit_kr, old_fly, old_del) = if sv {
            (
                &next_c2s,
                &next_s2c,
                &kr_by_server,
                &kr_by_client,
                &t.old_c2s_inflight,
                &t.old_c2s_delivered,
            )
        } else {
            (
                &next_s2c,
                &next_c2s,
                &kr_by_client,
                &kr_by_server,
                &t.old_s2c_inflight,
                &t.old_s2c_delivered,
            )
        };
        let mut a = |n: &str, w: Vec<u8>, k: Kind| attacks.push((n.to_string(), sv, w, k));
        a(
            "reflected DATA (other direction, same seq)",
            own.clone(),
            Kind::Aead,
        );
        a("reflected KEY_ROTATE", own_kr.clone(), Kind::Aead);
        a(
            "epoch-0 undelivered frame at epoch 1",
            old_fly.clone(),
            Kind::Nonce,
        );
        a(
            "epoch-0 delivered frame at epoch 1",
            old_del.clone(),
            Kind::Nonce,
        );
        let mut rew = old_fly.clone();
        rew[21..25].copy_from_slice(&1u32.to_be_bytes());
        a("epoch-0 frame, epoch bytes rewritten to 1", rew, Kind::Aead);
        for i in 0..12 {
            a(
                &format!("nonce byte {i} flipped"),
                flip(legit, 13 + i),
                Kind::Nonce,
            );
        }
        a("seq flipped only", flip(legit, 12), Kind::Nonce);
        a(
            "seq and nonce rewritten consistently",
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
        a(
            "epoch-0 KEY_ROTATE replayed at epoch 1",
            t.old_kr.clone(),
            Kind::Aead,
        );
        a(
            "KEY_ROTATE nonce bit flipped",
            flip(legit_kr, 1),
            Kind::Aead,
        );
        a("KEY_ROTATE tag bit flipped", flip(legit_kr, 60), Kind::Aead);
    }

    let total = attacks.len();
    for (name, sv, bytes, want) in attacks {
        let mut v = scenario().await;
        let mut c = scenario().await;
        let tag = format!("{} victim: {name}", if sv { "server" } else { "client" });
        let (victim, peer, ctl, ctl_peer) = if sv {
            (&mut v.server, &mut v.client, &mut c.server, &mut c.client)
        } else {
            (&mut v.client, &mut v.server, &mut c.client, &mut c.server)
        };
        let e = match rd(victim, &bytes).await {
            Err(e) => e,
            Ok(o) => panic!("{tag}: ACCEPTED {o:?}"),
        };
        assert_eq!(kind(&e), want, "{tag}: {e}");
        assert_same_state(&tag, victim, peer, ctl, ctl_peer).await;
    }
    assert!(total > 50, "attack list shrank: {total}");
}

#[tokio::test]
async fn fresh_channel_rejects_its_own_data_and_key_rotate() {
    for role in [Client, Server] {
        let (mut v, mut c) = (ch(role), ch(role));
        let (mut pv, mut pc) = (ch(other(role)), ch(other(role)));
        let (w, wc) = (wf(&mut v, b"reflect").await, wf(&mut c, b"reflect").await);
        assert_eq!(kind(&rd(&mut v, &w).await.unwrap_err()), Kind::Aead);
        let (k, kc) = (kr(&mut v, &R1).await, kr(&mut c, &R1).await);
        assert_eq!(kind(&rd(&mut v, &k).await.unwrap_err()), Kind::Aead);
        data(&mut pv, &w).await;
        data(&mut pc, &wc).await;
        rot(&mut pv, &k).await;
        rot(&mut pc, &kc).await;
        assert_same_state("fresh reflection", &mut v, &mut pv, &mut c, &mut pc).await;
    }
}

#[tokio::test]
async fn same_role_on_both_ends_never_interoperates() {
    for role in [Client, Server] {
        let (mut a, mut b) = (ch(role), ch(role));
        let w = wf(&mut a, b"mixup").await;
        assert_eq!(
            kind(&rd(&mut b, &w).await.unwrap_err()),
            Kind::Aead,
            "{role:?} DATA"
        );
        let k = kr(&mut a, &R1).await;
        assert_eq!(
            kind(&rd(&mut b, &k).await.unwrap_err()),
            Kind::Aead,
            "{role:?} KR"
        );
        a.rotate_key(&R1);
        b.rotate_key(&R1);
        let w = wf(&mut a, b"mixup after rotation").await;
        assert_eq!(
            kind(&rd(&mut b, &w).await.unwrap_err()),
            Kind::Aead,
            "{role:?} DATA e1"
        );
        let mut ctl = ch(role);
        ctl.rotate_key(&R1);
        let (mut pb, mut pc) = (ch(other(role)), ch(other(role)));
        pb.rotate_key(&R1);
        pc.rotate_key(&R1);
        assert_same_state("role mix-up", &mut b, &mut pb, &mut ctl, &mut pc).await;
    }
}

#[tokio::test]
async fn rotation_keeps_both_directions_in_step_for_three_epochs() {
    let (mut c, mut s) = (ch(Client), ch(Server));
    let mut seen = std::collections::HashSet::new();
    for (epoch, r) in [(0u32, R1), (1, R2), (2, R3)] {
        for i in 0..3u64 {
            let w = wf(&mut c, b"same").await;
            assert_eq!((seq_of(&w), epoch_of(&w)), (i, epoch));
            assert!(seen.insert(w[25..].to_vec()), "c2s (key, nonce) reused");
            assert_eq!(data(&mut s, &w).await, b"same");
            let w = wf(&mut s, b"same").await;
            assert_eq!(epoch_of(&w), epoch);
            assert!(seen.insert(w[25..].to_vec()), "s2c (key, nonce) reused");
            assert_eq!(data(&mut c, &w).await, b"same");
        }
        // Real flow on one stream: DATA, KEY_ROTATE, DATA of the next epoch.
        let mut stream = wf(&mut s, b"same").await;
        assert!(seen.insert(stream[25..].to_vec()));
        stream.extend(kr(&mut s, &r).await);
        s.rotate_key(&r);
        let first = wf(&mut s, b"same").await;
        assert_eq!((seq_of(&first), epoch_of(&first)), (0, epoch + 1));
        assert!(seen.insert(first[25..].to_vec()));
        stream.extend(first);
        let mut cur = Cursor::new(stream);
        assert!(matches!(c.read_frame(&mut cur).await, Ok(FrameResult::Data(d)) if d == b"same"));
        match c.read_frame(&mut cur).await {
            Ok(FrameResult::KeyRotate(n)) => c.rotate_key(&n),
            o => panic!("{o:?}"),
        }
        assert!(matches!(c.read_frame(&mut cur).await, Ok(FrameResult::Data(d)) if d == b"same"));
    }
    assert_eq!(seen.len(), 3 * (6 + 2));
}

const TRANSCRIPT: &str = include_str!("vectors/interop_transcript.json");

/// Regenerates `vectors/interop_transcript.json` (consumed by the JS SDK tests) when
/// `LATTICESHIELD_WRITE_TRANSCRIPT` names the output path; otherwise does nothing.
/// KEY_ROTATE frames carry a random GCM nonce, so the output differs on every run.
#[tokio::test]
async fn write_interop_transcript_on_request() {
    let Ok(path) = std::env::var("LATTICESHIELD_WRITE_TRANSCRIPT") else {
        return;
    };
    let (mut c, mut s) = (ch(Client), ch(Server));
    let mut steps: Vec<String> = Vec::new();
    for (e, r) in [(0, Some(R1)), (1, Some(R2)), (2, None)] {
        for i in 0..2 {
            let pt = format!("s2c e{e} #{i}");
            let w = wf(&mut s, pt.as_bytes()).await;
            assert_eq!(data(&mut c, &w).await, pt.as_bytes());
            steps.push(format!(
                r#"{{"t":"s2c","pt":"{}","hex":"{}"}}"#,
                hex(pt.as_bytes()),
                hex(&w)
            ));
            let pt = format!("c2s e{e} #{i}");
            let w = wf(&mut c, pt.as_bytes()).await;
            assert_eq!(data(&mut s, &w).await, pt.as_bytes());
            steps.push(format!(
                r#"{{"t":"c2s","seq":{i},"epoch":{e},"pt":"{}","hex":"{}"}}"#,
                hex(pt.as_bytes()),
                hex(&w)
            ));
        }
        if let Some(r) = r {
            let k = kr(&mut s, &r).await;
            s.rotate_key(&r);
            let n = rot(&mut c, &k).await;
            c.rotate_key(&n);
            steps.push(format!(r#"{{"t":"kr","hex":"{}"}}"#, hex(&k)));
        }
    }
    let json = format!(
        r#"{{"session_key":"{}","steps":[{}]}}"#,
        hex(&SK),
        steps.join(",")
    );
    std::fs::write(path, json).unwrap();
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Extracts `"key":"value"` from one transcript step (flat JSON, no serde in this crate).
fn get<'a>(step: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\":");
    let rest = &step[step.find(&needle)? + needle.len()..];
    let rest = rest.trim_start_matches('"');
    let end = rest.find(['"', ',', '}']).unwrap();
    Some(&rest[..end])
}

#[tokio::test]
async fn rust_client_follows_the_committed_interop_transcript() {
    let sk: [u8; 32] = unhex(get(TRANSCRIPT, "session_key").unwrap())
        .try_into()
        .unwrap();
    let mut c = EncryptedChannel::new(&sk, Client, MAX);
    let steps = &TRANSCRIPT[TRANSCRIPT.find('[').unwrap() + 1..TRANSCRIPT.rfind(']').unwrap()];
    let mut counts = (0, 0, 0);
    for step in steps.split("},{") {
        let wire = unhex(get(step, "hex").unwrap());
        match get(step, "t").unwrap() {
            "s2c" => {
                assert_eq!(data(&mut c, &wire).await, unhex(get(step, "pt").unwrap()));
                counts.0 += 1;
            }
            "c2s" => {
                let pt = unhex(get(step, "pt").unwrap());
                assert_eq!(wf(&mut c, &pt).await, wire, "c2s step {step}");
                counts.1 += 1;
            }
            _ => {
                let n = rot(&mut c, &wire).await;
                c.rotate_key(&n);
                counts.2 += 1;
            }
        }
    }
    assert_eq!(counts, (6, 6, 2));
}
