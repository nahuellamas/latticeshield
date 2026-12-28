//! Protocol v2 key rotation per direction (T4.3a correction, the TLS 1.3
//! KeyUpdate model): a KEY_ROTATE re-keys only the direction it travels in.
use std::collections::HashSet;
use std::io::Cursor;

use latticeshield_crypto::schedule::{CombinerInput, KeySchedule};
use latticeshield_crypto::suite::SuiteId;
use latticeshield_crypto::ChannelRole::{self, Client, Server};
use latticeshield_crypto::{EncryptedChannel, FrameError, FrameResult};

const MAX: usize = 64 * 1024;
const SCHEDULE: &str = include_str!("vectors/v2_key_schedule.json");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn get<'a>(obj: &'a str, name: &str) -> &'a str {
    let needle = format!("\"{name}\": \"");
    let start = obj.find(&needle).unwrap() + needle.len();
    &obj[start..start + obj[start..].find('"').unwrap()]
}

fn ch(suite: SuiteId, role: ChannelRole) -> EncryptedChannel {
    let id = format!("\"suite_id\": \"{:04x}\"", suite.wire_id());
    let v = &SCHEDULE[SCHEDULE.find(&id).unwrap()..];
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
    let ks = KeySchedule::derive(
        suite,
        &input,
        &nonce("client_nonce"),
        &nonce("server_nonce"),
        &unhex(get(v, "transcript_hash")),
    )
    .unwrap();
    let (c2s, s2c) = ks.into_traffic_keys();
    EncryptedChannel::new_v2(suite, role, c2s, s2c, MAX).unwrap()
}

fn pair(suite: SuiteId) -> (EncryptedChannel, EncryptedChannel) {
    (ch(suite, Client), ch(suite, Server))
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

/// `(seq, epoch)` carried in a DATA or KEY_ROTATE frame's nonce.
fn nonce_of(w: &[u8]) -> &[u8] {
    if w[0] == 0x02 {
        &w[1..13]
    } else {
        &w[13..25]
    }
}
fn seq_epoch(w: &[u8]) -> (u64, u32) {
    let n = nonce_of(w);
    (
        u64::from_be_bytes(n[..8].try_into().unwrap()),
        u32::from_be_bytes(n[8..].try_into().unwrap()),
    )
}

/// The verifier's reproduction: the client's p1 is dropped while the server
/// rotates its direction; the client's next record must not be accepted.
#[tokio::test]
async fn tail_of_the_other_direction_cannot_be_dropped_across_a_rotation() {
    for suite in SuiteId::ALL {
        let (mut c, mut s) = pair(suite);
        let p0 = wf(&mut c, b"p0").await;
        let _p1 = wf(&mut c, b"p1").await;
        assert_eq!(data(&mut s, &p0).await, b"p0");
        let k = kr(&mut s, &[1; 32]).await;
        rot(&mut c, &k).await;
        let e0 = wf(&mut c, b"e0").await;
        assert_eq!(
            seq_epoch(&e0),
            (2, 0),
            "{suite:?}: client direction unchanged"
        );
        match rd(&mut s, &e0).await {
            Err(FrameError::SequenceGap {
                expected: 1,
                received: 2,
            }) => {}
            o => panic!("{suite:?}: {o:?}"),
        }
    }
}

/// A record the client sent before it processed the server's KEY_ROTATE is
/// still under the client's unchanged key, so the server accepts it.
#[tokio::test]
async fn a_record_in_flight_during_the_peer_rotation_is_accepted() {
    for suite in SuiteId::ALL {
        let (mut c, mut s) = pair(suite);
        let k = kr(&mut s, &[2; 32]).await;
        let inflight = wf(&mut c, b"in flight").await;
        assert_eq!(data(&mut s, &inflight).await, b"in flight", "{suite:?}");
        assert_eq!(rot(&mut c, &k).await, [2; 32]);
        let w = wf(&mut s, b"s2c after").await;
        assert_eq!(seq_epoch(&w), (0, 1));
        assert_eq!(data(&mut c, &w).await, b"s2c after");
    }
}

/// The documented caller rule: after reading the peer's rotation, rotate your
/// own direction once if `send_epoch_behind()`.
async fn follow(me: &mut EncryptedChannel, salt: &[u8; 32]) -> Option<Vec<u8>> {
    if me.send_epoch_behind() {
        Some(kr(me, salt).await)
    } else {
        None
    }
}

#[tokio::test]
async fn simultaneous_rotations_end_at_epoch_one_with_no_further_rotation() {
    for suite in SuiteId::ALL {
        let (mut c, mut s) = pair(suite);
        let kc = kr(&mut c, &[3; 32]).await;
        let ks = kr(&mut s, &[4; 32]).await;
        assert!(!c.send_epoch_behind() && !s.send_epoch_behind());
        assert_eq!(rot(&mut s, &kc).await, [3; 32]);
        assert_eq!(rot(&mut c, &ks).await, [4; 32]);
        assert!(follow(&mut c, &[5; 32]).await.is_none(), "{suite:?}");
        assert!(follow(&mut s, &[5; 32]).await.is_none(), "{suite:?}");
        for i in 0..3u8 {
            let w = wf(&mut c, &[i]).await;
            assert_eq!(seq_epoch(&w), (u64::from(i), 1));
            assert_eq!(data(&mut s, &w).await, [i]);
            let w = wf(&mut s, &[i]).await;
            assert_eq!(seq_epoch(&w), (u64::from(i), 1));
            assert_eq!(data(&mut c, &w).await, [i]);
        }
    }
}

#[tokio::test]
async fn reciprocity_rotates_the_other_direction_exactly_once() {
    for suite in SuiteId::ALL {
        let (mut c, mut s) = pair(suite);
        let k = kr(&mut s, &[6; 32]).await;
        assert!(!s.send_epoch_behind());
        assert!(!c.send_epoch_behind(), "before the frame is read");
        rot(&mut c, &k).await;
        assert!(c.send_epoch_behind(), "{suite:?}");
        let back = follow(&mut c, &[7; 32]).await.expect("client rotates once");
        assert!(!c.send_epoch_behind());
        assert_eq!(rot(&mut s, &back).await, [7; 32]);
        assert!(
            follow(&mut s, &[8; 32]).await.is_none(),
            "no third rotation"
        );
        let w = wf(&mut c, b"c2s").await;
        assert_eq!(seq_epoch(&w), (0, 1));
        assert_eq!(data(&mut s, &w).await, b"c2s");
        let w = wf(&mut s, b"s2c").await;
        assert_eq!(seq_epoch(&w), (0, 1));
        assert_eq!(data(&mut c, &w).await, b"s2c");
    }
}

#[tokio::test]
async fn one_direction_rotating_twenty_times_keeps_both_directions_working() {
    for suite in SuiteId::ALL {
        let (mut c, mut s) = pair(suite);
        for i in 0..20u8 {
            let k = kr(&mut s, &[i; 32]).await;
            let w = wf(&mut c, &[i]).await;
            assert_eq!(seq_epoch(&w), (u64::from(i), 0));
            assert_eq!(data(&mut s, &w).await, [i]);
            assert_eq!(rot(&mut c, &k).await, [i; 32]);
            let w = wf(&mut s, &[i, i]).await;
            assert_eq!(seq_epoch(&w), (0, u32::from(i) + 1));
            assert_eq!(data(&mut c, &w).await, [i, i]);
        }
        let w = wf(&mut c, b"still epoch 0").await;
        assert_eq!(seq_epoch(&w), (20, 0));
        assert_eq!(data(&mut s, &w).await, b"still epoch 0");
    }
}

fn is_rejected(r: &Result<FrameResult, FrameError>) -> bool {
    r.is_err()
}

#[tokio::test]
async fn rotation_frames_replayed_dropped_reordered_or_misdirected_are_rejected() {
    for suite in SuiteId::ALL {
        // Replayed after it took effect.
        let (mut c, mut s) = pair(suite);
        let k = kr(&mut s, &[1; 32]).await;
        rot(&mut c, &k).await;
        assert!(is_rejected(&rd(&mut c, &k).await), "{suite:?} replay");
        let w = wf(&mut s, b"ok").await;
        assert_eq!(data(&mut c, &w).await, b"ok");
        // Dropped: the next record of that direction is under the new epoch.
        let (mut c, mut s) = pair(suite);
        let _lost = kr(&mut s, &[1; 32]).await;
        let w = wf(&mut s, b"lost epoch").await;
        assert!(is_rejected(&rd(&mut c, &w).await), "{suite:?} dropped");
        let w = wf(&mut c, b"c2s unaffected").await;
        assert_eq!(data(&mut s, &w).await, b"c2s unaffected");
        // Reordered: a record written before the rotation delivered after it.
        let (mut c, mut s) = pair(suite);
        let d0 = wf(&mut s, b"d0").await;
        let k = kr(&mut s, &[1; 32]).await;
        assert!(matches!(
            rd(&mut c, &k).await,
            Err(FrameError::SequenceGap { .. })
        ));
        assert!(is_rejected(&rd(&mut c, &d0).await));
        // Misdirected: a frame fed back to its sender, or across directions.
        let (mut c, mut s) = pair(suite);
        let kc = kr(&mut c, &[1; 32]).await;
        let ks = kr(&mut s, &[1; 32]).await;
        assert!(matches!(
            rd(&mut c, &kc).await,
            Err(FrameError::AeadFailure)
        ));
        assert!(matches!(
            rd(&mut s, &ks).await,
            Err(FrameError::AeadFailure)
        ));
        assert_eq!(rot(&mut s, &kc).await, [1; 32]);
        assert_eq!(rot(&mut c, &ks).await, [1; 32]);
    }
}

/// No (direction, key, nonce) repeats: within an epoch of a direction DATA and
/// KEY_ROTATE share its counter; each epoch of a direction has its own key and
/// its own epoch bytes. Ten epochs per direction, rotated at different times.
#[tokio::test]
async fn no_nonce_repeats_over_ten_epochs_per_direction() {
    for suite in SuiteId::ALL {
        let (mut c, mut s) = pair(suite);
        let mut seen = HashSet::new();
        let mut note = |dir: &str, f: &[u8]| {
            assert!(
                seen.insert((dir.to_string(), nonce_of(f).to_vec())),
                "{dir}"
            );
        };
        let (mut ce, mut se) = (0u32, 0u32);
        for i in 0..40u32 {
            let w = wf(&mut c, &[i as u8]).await;
            assert_eq!(seq_epoch(&w).1, ce);
            note("c2s", &w);
            assert_eq!(data(&mut s, &w).await, [i as u8]);
            let w = wf(&mut s, &[i as u8]).await;
            assert_eq!(seq_epoch(&w).1, se);
            note("s2c", &w);
            assert_eq!(data(&mut c, &w).await, [i as u8]);
            if i % 3 == 0 && se < 10 {
                let k = kr(&mut s, &[i as u8; 32]).await;
                note("s2c", &k);
                rot(&mut c, &k).await;
                se += 1;
            }
            if i % 4 == 1 && ce < 10 {
                let k = kr(&mut c, &[i as u8; 32]).await;
                note("c2s", &k);
                rot(&mut s, &k).await;
                ce += 1;
            }
        }
        assert_eq!((ce, se), (10, 10));
    }
}

/// Accepts `left` bytes, then fails every write; the flush fails too.
struct FailsAfter {
    left: usize,
    written: Vec<u8>,
}

impl tokio::io::AsyncWrite for FailsAfter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let n = buf.len().min(self.left);
        if n == 0 {
            return std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        self.left -= n;
        self.written.extend_from_slice(&buf[..n]);
        std::task::Poll::Ready(Ok(n))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// A KEY_ROTATE whose write fails consumes its sequence number and does not
/// re-key: the next record is the one an unrotated channel seals after one record.
/// The error names the part of the frame that was being written.
#[tokio::test]
async fn failed_rotation_write_consumes_the_seq_and_keeps_the_key() {
    for suite in SuiteId::ALL {
        for (left, what) in [
            (0, "write KEY_ROTATE type"),
            (1, "write KEY_ROTATE gcm_nonce"),
            (13, "write KEY_ROTATE encrypted salt"),
            (45, "write KEY_ROTATE tag"),
            (61, "flush KEY_ROTATE"),
        ] {
            let (mut c, mut twin) = (ch(suite, Client), ch(suite, Client));
            let mut sink = FailsAfter {
                left,
                written: Vec::new(),
            };
            let e = c.send_key_rotate(&mut sink, &[1; 32]).await.unwrap_err();
            assert_eq!(e.to_string(), what, "{suite:?}");
            assert_eq!(
                e.root_cause()
                    .downcast_ref::<std::io::Error>()
                    .unwrap()
                    .kind(),
                std::io::ErrorKind::BrokenPipe
            );
            let sealed = kr(&mut ch(suite, Client), &[1; 32]).await;
            assert_eq!(sink.written, sealed[..left], "{suite:?} {what}");
            wf(&mut twin, b"skipped").await;
            let next = wf(&mut c, b"next").await;
            assert_eq!(seq_epoch(&next), (1, 0), "{suite:?} {what}");
            assert_eq!(next, wf(&mut twin, b"next").await, "{suite:?} {what}");
        }
    }
}
