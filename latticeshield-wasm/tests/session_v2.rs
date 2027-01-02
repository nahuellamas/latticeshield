//! Protocol v2 client session against the real server side of `latticeshield-crypto`
//! (`handshake_v2::server_respond` and a server `EncryptedChannel`), for both suites.
//!
//! Each case of the two server-hello sweeps is a full handshake, so by default they take
//! every byte around the field edges and a sample inside the long fields. The sweeps over
//! every byte (minutes in a debug build) are ignored by default; run them with
//! `cargo test --release -p latticeshield-wasm --test session_v2 -- --ignored`.
#![cfg(not(target_arch = "wasm32"))]

use latticeshield_crypto::channel::{complete_frame_len, END_FRAME_LEN, KEY_ROTATE_FRAME_LEN};
use latticeshield_crypto::handshake_v2::{server_respond, ClientConfig, ServerConfig, ServerNext};
use latticeshield_crypto::keyfile::{encode_signing_key, encode_verifying_key, fingerprint};
use latticeshield_crypto::sig::SigningKey;
use latticeshield_crypto::suite::SuiteId;
use latticeshield_crypto::transport::{client_handshake, Established, TransportError};
use latticeshield_crypto::wire::{
    server_hello_signed_len, ClientHello, ErrorFrame, ErrorReason, MessageType, HEADER_LEN,
};
use latticeshield_crypto::{ChannelRole, EncryptedChannel, FrameResult};
use latticeshield_wasm::session::{ClientSession, SessionEvent};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

const S1: SuiteId = SuiteId::X25519MlKem768;
const S2: SuiteId = SuiteId::P384MlKem1024;
const MAX: usize = 1024;

/// Fixed-seed RNG: SHA-256(seed || counter) blocks. For tests only.
struct TestRng(u64, u64);

impl RngCore for TestRng {
    fn next_u32(&mut self) -> u32 {
        rand_core::impls::next_u32_via_fill(self)
    }
    fn next_u64(&mut self) -> u64 {
        rand_core::impls::next_u64_via_fill(self)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(32) {
            let block = Sha256::new()
                .chain_update(self.0.to_be_bytes())
                .chain_update(self.1.to_be_bytes())
                .finalize();
            self.1 += 1;
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for TestRng {}

fn rng(seed: u64) -> TestRng {
    TestRng(seed, 0)
}

fn key(suite: SuiteId, tag: u8) -> SigningKey {
    SigningKey::from_seed(suite.params().signature, &[tag; 32]).unwrap()
}

/// The pinned `LSK2` verifying-key file of the bridge key.
fn pinned(suite: SuiteId) -> Vec<u8> {
    encode_verifying_key(&key(suite, 7).verifying_key())
}

/// A started session and its ClientHello; always the same ones for a suite.
fn begin(suite: SuiteId) -> (ClientSession, Vec<u8>) {
    ClientSession::start(&pinned(suite), MAX, &mut rng(1)).unwrap()
}

/// The bridge's answer to `m1`, signed with key `tag`, and its channel.
fn respond(suite: SuiteId, tag: u8, m1: &[u8]) -> (Vec<u8>, EncryptedChannel) {
    let config = ServerConfig::new(vec![S2, S1], key(suite, tag), None).unwrap();
    let r = server_respond(&config, m1, &mut rng(2)).unwrap();
    let ServerNext::Done(session) = r.next else {
        panic!("client authentication was not required");
    };
    let (c2s, s2c) = session.into_traffic_keys();
    let ch = EncryptedChannel::new_v2(suite, ChannelRole::Server, c2s, s2c, MAX).unwrap();
    (r.server_hello, ch)
}

fn push(s: &mut ClientSession, bytes: &[u8]) -> Vec<SessionEvent> {
    s.push(bytes, &mut rng(3))
}

/// An established session and the bridge channel that read its confirmation record.
fn established(suite: SuiteId) -> (ClientSession, EncryptedChannel) {
    let (mut s, m1) = begin(suite);
    let (m2, mut bridge) = respond(suite, 7, &m1);
    let events = push(&mut s, &m2);
    let SessionEvent::Send(record) = &events[0] else {
        panic!("{events:?}");
    };
    assert_eq!(open(&mut bridge, record), [Vec::<u8>::new()]);
    (s, bridge)
}

/// Opens every record in `wire`; all must be DATA and nothing may be left over.
fn open(ch: &mut EncryptedChannel, mut wire: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while !wire.is_empty() {
        let n = complete_frame_len(wire, MAX).unwrap().unwrap();
        match ch.open_frame(&wire[..n]).unwrap() {
            FrameResult::Data(d) => out.push(d),
            FrameResult::KeyRotate(_) => panic!("unexpected KEY_ROTATE"),
            FrameResult::End => panic!("unexpected END"),
        }
        wire = &wire[n..];
    }
    out
}

fn record(ch: &mut EncryptedChannel, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    ch.seal_frame(data, &mut out).unwrap();
    out
}

fn rotate(ch: &mut EncryptedChannel, salt: u8) -> Vec<u8> {
    let mut out = Vec::new();
    ch.seal_key_rotate(&[salt; 32], &mut out).unwrap();
    out
}

fn data(d: &[u8]) -> SessionEvent {
    SessionEvent::Data(d.to_vec())
}

/// Pushing `bytes` returns exactly `before` and then the error event with `code` (so
/// nothing of the bad frame or after it comes back), and the session is dead. Returns
/// the error as text.
#[track_caller]
fn assert_fails_after(
    s: &mut ClientSession,
    bytes: &[u8],
    before: &[SessionEvent],
    code: &str,
) -> String {
    let mut events = push(s, bytes);
    let Some(SessionEvent::Error(e)) = events.pop() else {
        panic!("no error event at the end");
    };
    assert_eq!(e.code(), code, "{e}");
    assert_eq!(e.to_string(), format!("{code}: {}", e.message()));
    assert_eq!(events, before);
    assert_dead(s);
    e.to_string()
}

/// [`assert_fails_after`] with nothing before the error.
#[track_caller]
fn assert_fails(s: &mut ClientSession, bytes: &[u8], code: &str) -> String {
    assert_fails_after(s, bytes, &[], code)
}

/// What the session sends before it fails the handshake with `reason`.
fn refusal(reason: ErrorReason) -> SessionEvent {
    SessionEvent::Send(ErrorFrame { reason }.encode().unwrap())
}

/// [`assert_fails`] during the handshake: the bridge is told `reason` first.
#[track_caller]
fn assert_refuses(s: &mut ClientSession, bytes: &[u8], code: &str, reason: ErrorReason) {
    assert_fails_after(s, bytes, &[refusal(reason)], code);
}

fn run<F: std::future::Future>(f: F) -> F::Output {
    let rt = tokio::runtime::Builder::new_current_thread().build();
    rt.unwrap().block_on(f)
}

/// The handshake of the native client against a bridge that answers `reply`, with the key
/// and the random bytes of [`begin`], and everything it wrote.
fn native(suite: SuiteId, reply: &[u8]) -> (Result<Established, TransportError>, Vec<u8>) {
    let config = ClientConfig::new(vec![suite], key(suite, 7).verifying_key(), None).unwrap();
    let mut stream = tokio::io::join(reply, Vec::new());
    let result = run(client_handshake(&mut stream, &config, &mut rng(1), MAX));
    (result, stream.into_inner().1)
}

/// Nothing is sealed, opened or answered any more: one error event, or a failed `seal`.
#[track_caller]
fn assert_dead(s: &mut ClientSession) {
    for bytes in [&[][..], &[1, 0, 0, 0, 16]] {
        let events = push(s, bytes);
        let [SessionEvent::Error(e)] = &events[..] else {
            panic!("{events:?}");
        };
        assert_eq!(e.code(), "session_dead");
        assert_eq!(s.seal(b"x").unwrap_err().code(), "session_dead");
        assert_eq!(s.end().unwrap_err().code(), "session_dead");
    }
}

/// Runs `f` for every index below `n`, spread over the machine's cores.
fn for_each_index(n: usize, f: impl Fn(usize) + Sync) {
    let workers = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|scope| {
        for w in 0..workers {
            let f = &f;
            scope.spawn(move || (w..n).step_by(workers).for_each(f));
        }
    });
}

/// Lengths of the server hello up to the end of each field, header first.
fn field_edges(suite: SuiteId) -> [usize; 8] {
    let p = suite.params();
    let ecdh = HEADER_LEN + 3 + 32;
    let kem = ecdh + p.ecdh_public_key_len;
    let flag = kem + p.kem_ciphertext_len;
    let signature = server_hello_signed_len(suite);
    assert_eq!(signature, flag + 1);
    let mac = signature + p.signature_len;
    [
        0,
        HEADER_LEN,
        ecdh,
        kem,
        flag,
        signature,
        mac,
        mac + p.hash_output_len,
    ]
}

/// Whether the default sweep takes index `i`: near an edge, or one in 97.
fn sampled(i: usize, edges: &[usize]) -> bool {
    i.is_multiple_of(97) || edges.iter().any(|e| i.abs_diff(*e) <= 4)
}

// ── Create ───────────────────────────────────────────────────────────────────

#[test]
fn client_hello_offers_the_suites_of_the_pinned_key() {
    for suite in [S1, S2] {
        let (_, m1) = begin(suite);
        let hello = ClientHello::decode(&m1).unwrap();
        assert_eq!(hello.offered_suites().collect::<Vec<_>>(), [suite]);
        assert_eq!(hello.offers.len(), 1);
    }
}

#[test]
fn defective_pinned_key_file_is_named() {
    let start = |file: &[u8]| ClientSession::start(file, MAX, &mut rng(1)).err().unwrap();
    for suite in [S1, S2] {
        let good = pinned(suite);
        let with = |i: usize, v: u8| {
            let mut f = good.clone();
            f[i] = v;
            f
        };
        let body = good.len() - 6;
        for (file, message) in [
            (
                good[..5].to_vec(),
                "key file is shorter than its header".to_string(),
            ),
            (
                with(0, b'X'),
                "not a LatticeShield v2 key file (missing header); regenerate the key".into(),
            ),
            (with(4, 9), "unknown key kind 0x09".into()),
            (with(5, 9), "unknown signature algorithm id 0x09".into()),
            (
                encode_signing_key(&key(suite, 7)).to_vec(),
                "expected a Verifying key file, found a Signing key file".into(),
            ),
            (
                good[..good.len() - 1].to_vec(),
                format!("key file body is {} bytes, expected {body}", body - 1),
            ),
            (
                [&good[..], &[0]].concat(),
                format!("key file body is {} bytes, expected {body}", body + 1),
            ),
        ] {
            let e = start(&file);
            assert_eq!(e.code(), "invalid_pinned_key");
            assert_eq!(
                e.to_string(),
                format!("invalid_pinned_key: pinned bridge key: {message}")
            );
        }
    }
}

#[test]
fn max_frame_size_outside_1024_bytes_to_16_mib_is_refused() {
    let start = |max| ClientSession::start(&pinned(S1), max, &mut rng(1));
    for max in [1024, 16 * 1024 * 1024] {
        assert!(start(max).is_ok(), "{max}");
    }
    for max in [0, 1023, 16 * 1024 * 1024 + 1, u32::MAX as usize] {
        let e = start(max).err().unwrap();
        assert_eq!(
            e.to_string(),
            format!("invalid_max_frame_size: max frame size must be an integer between 1024 and 16777216 bytes, got {max}")
        );
        assert_eq!(e.code(), "invalid_max_frame_size");
    }
}

// ── Handshake and data ───────────────────────────────────────────────────────

#[test]
fn server_hello_establishes_and_confirms_with_one_empty_record() {
    for (suite, name) in [(S1, "x25519-mlkem768"), (S2, "p384-mlkem1024")] {
        let (mut s, m1) = begin(suite);
        let (m2, mut bridge) = respond(suite, 7, &m1);
        let events = push(&mut s, &m2);
        let [SessionEvent::Send(confirmation), SessionEvent::Established {
            suite: got,
            fingerprint: fp,
        }] = &events[..]
        else {
            panic!("{events:?}");
        };
        assert_eq!(got, name);
        assert_eq!(*fp, fingerprint(&key(suite, 7).verifying_key()));
        // Type DATA, length 16 (the tag), sequence 0, nonce 0 (sequence 0, epoch 0).
        let mut header = vec![1, 0, 0, 0, 16];
        header.extend([0; 20]);
        assert_eq!(confirmation[..25], header);
        assert_eq!(confirmation.len(), 25 + 16);
        assert_eq!(open(&mut bridge, confirmation), [Vec::<u8>::new()]);
    }
}

#[test]
fn data_flows_both_ways() {
    for suite in [S1, S2] {
        let (mut s, mut bridge) = established(suite);
        for i in 0..3u8 {
            let up = s.seal(&[i; 100]).unwrap();
            assert_eq!(open(&mut bridge, &up), [vec![i; 100]]);
            let down = record(&mut bridge, &[i + 50; 200]);
            assert_eq!(push(&mut s, &down), [data(&[i + 50; 200])]);
        }
        // An empty record carries no application data.
        let empty = record(&mut bridge, b"");
        assert_eq!(push(&mut s, &empty), []);
    }
}

#[test]
fn fragmentation_does_not_change_the_events() {
    fragmentation_sweep(false);
}

#[test]
#[ignore = "every offset: minutes in a debug build"]
fn every_fragmentation_gives_the_same_events() {
    fragmentation_sweep(true);
}

fn fragmentation_sweep(every_offset: bool) {
    for suite in [S1, S2] {
        let (_, m1) = begin(suite);
        let (m2, mut bridge) = respond(suite, 7, &m1);
        let hello_len = m2.len();
        let edges = field_edges(suite);
        assert_eq!(edges[7], hello_len);
        let mut wire = m2;
        wire.extend(record(&mut bridge, b"first"));
        wire.extend(rotate(&mut bridge, 9));
        wire.extend(record(&mut bridge, b"second"));
        // One RNG per session: the rotation salt must not depend on the chunks.
        let run = |chunks: &[&[u8]]| {
            let (mut s, r) = (begin(suite).0, &mut rng(3));
            let mut events = Vec::new();
            for c in chunks {
                events.extend(s.push(c, r));
            }
            events
        };
        let merged = run(&[&wire]);
        assert_eq!(merged.len(), 5, "{merged:?}");
        assert!(matches!(merged[0], SessionEvent::Send(_)));
        assert!(matches!(merged[1], SessionEvent::Established { .. }));
        assert_eq!(merged[2], data(b"first"));
        assert!(matches!(&merged[3], SessionEvent::Send(f) if f.len() == KEY_ROTATE_FRAME_LEN));
        assert_eq!(merged[4], data(b"second"));

        assert_eq!(run(&wire.chunks(1).collect::<Vec<_>>()), merged);
        for_each_index(wire.len(), |at| {
            if !(every_offset || at > hello_len || sampled(at, &edges)) {
                return;
            }
            let (a, b) = wire.split_at(at);
            assert_eq!(run(&[a, b]), merged, "split at {at} (hello {hello_len})");
        });
    }
}

#[test]
fn record_waits_for_its_last_byte() {
    for suite in [S1, S2] {
        let (mut s, mut bridge) = established(suite);
        let wire = record(&mut bridge, b"whole");
        let (head, last) = wire.split_at(wire.len() - 1);
        assert_eq!(push(&mut s, head), []);
        assert_eq!(push(&mut s, last), [data(b"whole")]);
    }
}

#[test]
fn seal_splits_large_input_in_order() {
    for suite in [S1, S2] {
        let (mut s, mut bridge) = established(suite);
        let input: Vec<u8> = (0..2 * MAX + 1).map(|i| (i % 251) as u8).collect();
        let sealed = s.seal(&input).unwrap();
        let parts = open(&mut bridge, &sealed);
        let sizes: Vec<_> = parts.iter().map(Vec::len).collect();
        assert_eq!(sizes, [MAX, MAX, 1]);
        assert_eq!(parts.concat(), input);
        // Exactly one full record; nothing to send for no bytes.
        let sealed = s.seal(&input[..MAX]).unwrap();
        assert_eq!(open(&mut bridge, &sealed), [input[..MAX].to_vec()]);
        assert_eq!(s.seal(&[]).unwrap(), []);
        let sealed = s.seal(b"after").unwrap();
        assert_eq!(open(&mut bridge, &sealed), [b"after".to_vec()]);
    }
}

#[test]
fn seal_before_established_fails_and_the_session_stays_usable() {
    for suite in [S1, S2] {
        let (mut s, m1) = begin(suite);
        let (m2, mut bridge) = respond(suite, 7, &m1);
        // Before any byte of the server hello and in the middle of it.
        assert_eq!(s.seal(b"early").unwrap_err().code(), "not_established");
        assert_eq!(push(&mut s, &m2[..100]), []);
        assert_eq!(s.seal(b"early").unwrap_err().code(), "not_established");
        let events = push(&mut s, &m2[100..]);
        let [SessionEvent::Send(confirmation), SessionEvent::Established { .. }] = &events[..]
        else {
            panic!("{events:?}");
        };
        assert_eq!(open(&mut bridge, confirmation), [Vec::<u8>::new()]);
        let up = s.seal(b"up").unwrap();
        assert_eq!(open(&mut bridge, &up), [b"up".to_vec()]);
        let down = record(&mut bridge, b"down");
        assert_eq!(push(&mut s, &down), [data(b"down")]);
    }
}

// ── Rotation ─────────────────────────────────────────────────────────────────

#[test]
fn each_bridge_rotation_is_answered_exactly_once() {
    for suite in [S1, S2] {
        let (mut s, mut bridge) = established(suite);
        for round in 0..3u8 {
            let wire = rotate(&mut bridge, round);
            let events = push(&mut s, &wire);
            let [SessionEvent::Send(answer)] = &events[..] else {
                panic!("{events:?}");
            };
            assert_eq!(answer.len(), KEY_ROTATE_FRAME_LEN);
            assert!(matches!(
                bridge.open_frame(answer).unwrap(),
                FrameResult::KeyRotate(_)
            ));
            assert!(!bridge.send_epoch_behind());

            let down = record(&mut bridge, &[round; 9]);
            assert_eq!(push(&mut s, &down), [data(&[round; 9])]);
            assert_eq!(push(&mut s, &[]), []);
            let up = s.seal(&[round; 8]).unwrap();
            assert_eq!(open(&mut bridge, &up), [vec![round; 8]]);
        }
    }
}

#[test]
fn rotations_in_a_row_are_each_answered_once() {
    for suite in [S1, S2] {
        let (mut s, mut bridge) = established(suite);
        let wire = [1, 2, 3].map(|salt| rotate(&mut bridge, salt)).concat();
        let events = push(&mut s, &wire);
        assert_eq!(events.len(), 3, "{events:?}");
        for event in &events {
            let SessionEvent::Send(answer) = event else {
                panic!("{events:?}");
            };
            assert!(matches!(
                bridge.open_frame(answer).unwrap(),
                FrameResult::KeyRotate(_)
            ));
        }
        assert!(!bridge.send_epoch_behind());
        let down = record(&mut bridge, b"down");
        assert_eq!(push(&mut s, &down), [data(b"down")]);
        let up = s.seal(b"up").unwrap();
        assert_eq!(open(&mut bridge, &up), [b"up".to_vec()]);
    }
}

#[test]
fn replayed_rotation_is_refused_after_its_first_answer() {
    for suite in [S1, S2] {
        let rotation = rotate(&mut established(suite).1, 1);
        // In a later call, then in the same one.
        let mut s = established(suite).0;
        let answer = push(&mut s, &rotation);
        assert!(matches!(&answer[..], [SessionEvent::Send(_)]));
        assert_fails(&mut s, &rotation, "protocol_violation");
        let mut s = established(suite).0;
        assert_fails_after(&mut s, &rotation.repeat(2), &answer, "protocol_violation");
    }
}

// ── Failures ─────────────────────────────────────────────────────────────────

#[test]
fn server_hello_signed_with_another_key_is_refused() {
    for suite in [S1, S2] {
        let (mut s, m1) = begin(suite);
        let (m2, _) = respond(suite, 8, &m1);
        let reason = ErrorReason::AuthenticationFailed;
        assert_refuses(&mut s, &m2, "server_auth_failed", reason);
    }
}

#[test]
fn genuine_server_hello_of_another_session_is_refused() {
    for (suite, other) in [(S1, S2), (S2, S1)] {
        // Same bridge key and suite, answering another ClientHello.
        let (_, m1) = ClientSession::start(&pinned(suite), MAX, &mut rng(9)).unwrap();
        let (m2, _) = respond(suite, 7, &m1);
        let reason = ErrorReason::AuthenticationFailed;
        assert_refuses(&mut begin(suite).0, &m2, "server_auth_failed", reason);
        // A suite this build knows but this session did not offer.
        let (m2, _) = respond(other, 7, &begin(other).1);
        let reason = ErrorReason::NoAcceptableSuite;
        assert_refuses(&mut begin(suite).0, &m2, "protocol_violation", reason);
    }
}

#[test]
fn tampered_server_hello_is_refused() {
    tampered_server_hello_sweep(false);
}

#[test]
#[ignore = "every byte: minutes in a debug build"]
fn every_tampered_server_hello_byte_is_refused() {
    tampered_server_hello_sweep(true);
}

fn tampered_server_hello_sweep(every_byte: bool) {
    for suite in [S1, S2] {
        let (_, m1) = begin(suite);
        let (m2, _) = respond(suite, 7, &m1);
        let edges = field_edges(suite);
        for_each_index(m2.len(), |i| {
            if !(every_byte || sampled(i, &edges)) {
                return;
            }
            // Header, version and suite id are structure. A changed P-384 point is not
            // on the curve; every 32-byte string is an X25519 key, so there the
            // signature fails, as it does for every other field.
            let structure = i < HEADER_LEN + 3;
            let off_curve = suite == S2 && (edges[2]..edges[3]).contains(&i);
            let code = if structure || off_curve {
                "protocol_violation"
            } else {
                "server_auth_failed"
            };
            let mut bad = m2.clone();
            bad[i] ^= 1;
            let (mut s, _) = begin(suite);
            let events = push(&mut s, &bad);
            let [SessionEvent::Send(frame), SessionEvent::Error(e)] = &events[..] else {
                panic!("byte {i}: {events:?}");
            };
            assert_eq!(e.code(), code, "byte {i}: {e}");
            // The bridge is told what the native client tells it.
            let (result, written) = native(suite, &bad);
            assert!(result.is_err(), "byte {i}");
            assert_eq!(written, [&m1[..], frame].concat(), "byte {i}");
            assert_dead(&mut s);
        });
    }
}

/// The wire of two good records, a bad one and a good one after it, once per kind of bad
/// record. `bridge` makes the wire of a fresh session for each kind.
fn bad_third_records(mut bridge: impl FnMut() -> EncryptedChannel) -> Vec<(&'static str, Vec<u8>)> {
    [
        "flipped tag",
        "replay",
        "oversized length",
        "unexpected type",
    ]
    .into_iter()
    .map(|kind| {
        let mut ch = bridge();
        let one = record(&mut ch, b"one");
        let two = record(&mut ch, b"two");
        let bad = match kind {
            "flipped tag" => {
                let mut r = record(&mut ch, b"bad");
                *r.last_mut().unwrap() ^= 1;
                r
            }
            "replay" => two.clone(),
            "oversized length" => [&[1][..], &(MAX as u32 + 17).to_be_bytes()].concat(),
            _ => vec![5, 0, 0, 0, 0],
        };
        let after = record(&mut ch, b"after");
        (kind, [one, two, bad, after].concat())
    })
    .collect()
}

#[test]
fn records_verified_before_a_bad_one_are_delivered() {
    for suite in [S1, S2] {
        let good = [data(b"one"), data(b"two")];
        for (kind, wire) in bad_third_records(|| established(suite).1) {
            println!("{kind}");
            let mut s = established(suite).0;
            assert_fails_after(&mut s, &wire, &good, "protocol_violation");
        }

        // The same in the call that brings the server hello.
        let (_, m1) = begin(suite);
        let (m2, _) = respond(suite, 7, &m1);
        let hello_events = push(&mut begin(suite).0, &m2);
        assert_eq!(hello_events.len(), 2);
        let before = [&hello_events[..], &good].concat();
        for (kind, wire) in bad_third_records(|| respond(suite, 7, &m1).1) {
            println!("{kind} with the server hello");
            let wire = [&m2[..], &wire].concat();
            let mut s = begin(suite).0;
            assert_fails_after(&mut s, &wire, &before, "protocol_violation");
        }
        let wire = [&m2[..], &[5]].concat();
        let mut s = begin(suite).0;
        assert_fails_after(&mut s, &wire, &hello_events, "protocol_violation");
    }
}

#[test]
fn rotation_answer_produced_before_a_bad_record_is_returned() {
    for suite in [S1, S2] {
        let (_, mut bridge) = established(suite);
        let rotation = rotate(&mut bridge, 1);
        // Same session, same RNG: the answer of a push that does not fail.
        let answer = push(&mut established(suite).0, &rotation);
        assert!(matches!(&answer[..], [SessionEvent::Send(_)]));
        let wire = [&rotation[..], &[5]].concat();
        let mut s = established(suite).0;
        assert_fails_after(&mut s, &wire, &answer, "protocol_violation");
    }
}

const REASONS: [(ErrorReason, &str); 6] = [
    (ErrorReason::NoAcceptableSuite, "bridge_no_acceptable_suite"),
    (
        ErrorReason::UnsupportedVersion,
        "bridge_unsupported_version",
    ),
    (ErrorReason::MalformedMessage, "bridge_malformed_message"),
    (
        ErrorReason::AuthenticationFailed,
        "bridge_authentication_failed",
    ),
    (
        ErrorReason::ClientAuthRequired,
        "bridge_client_auth_required",
    ),
    (ErrorReason::Unknown(0x2a), "bridge_unknown_error"),
];

#[test]
fn bridge_error_frame_gives_the_code_of_its_reason() {
    for suite in [S1, S2] {
        for (reason, code) in REASONS {
            let frame = ErrorFrame { reason }.encode().unwrap();
            // Instead of the server hello.
            let (mut s, _) = begin(suite);
            let message = assert_fails(&mut s, &frame, code);
            assert!(message.contains(reason.description()), "{message}");
            // Before the first record, as the native client accepts it.
            let (mut s, _) = established(suite);
            assert_eq!(push(&mut s, &frame[..3]), []);
            assert_fails(&mut s, &frame[3..], code);
            // After a record it is an unknown record type.
            let (mut s, mut bridge) = established(suite);
            let first = record(&mut bridge, b"x");
            assert_eq!(push(&mut s, &first), [data(b"x")]);
            assert_fails(&mut s, &frame, "protocol_violation");
            // Also when that record gave no event, or was a rotation.
            let (mut s, mut bridge) = established(suite);
            let empty = record(&mut bridge, b"");
            assert_eq!(push(&mut s, &empty), []);
            assert_fails(&mut s, &frame, "protocol_violation");
            let (mut s, mut bridge) = established(suite);
            let rotation = rotate(&mut bridge, 1);
            assert_eq!(push(&mut s, &rotation).len(), 1);
            assert_fails(&mut s, &frame, "protocol_violation");
        }
    }
}

#[test]
fn bridge_that_requires_a_client_key_is_refused() {
    for suite in [S1, S2] {
        // The demand counts only from the bridge that holds the pinned key.
        for (tag, code, reason) in [
            (7, "client_key_required", ErrorReason::ClientAuthRequired),
            (8, "server_auth_failed", ErrorReason::AuthenticationFailed),
        ] {
            let (mut s, m1) = begin(suite);
            let accepted = Some(vec![key(suite, 20).verifying_key()]);
            let config = ServerConfig::new(vec![suite], key(suite, tag), accepted).unwrap();
            let m2 = server_respond(&config, &m1, &mut rng(2))
                .unwrap()
                .server_hello;
            assert_refuses(&mut s, &m2, code, reason);
        }
    }
}

#[test]
fn unexpected_frame_type_is_a_protocol_violation() {
    for suite in [S1, S2] {
        // Our own hello sent back, a DATA record and an unknown type in the handshake.
        let (_, m1) = begin(suite);
        for bytes in [&m1[..], &[3, 0, 0, 0, 0], &[7, 0, 0, 0, 0]] {
            let reason = ErrorReason::MalformedMessage;
            assert_refuses(&mut begin(suite).0, bytes, "protocol_violation", reason);
        }
        // Unknown record types, and a second server hello.
        for t in [0x00, 0x05, 0x99] {
            assert_fails(&mut established(suite).0, &[t], "protocol_violation");
        }
        let (mut s, m1) = begin(suite);
        let (m2, _) = respond(suite, 7, &m1);
        assert!(matches!(
            push(&mut s, &m2)[..],
            [SessionEvent::Send(_), SessionEvent::Established { .. }]
        ));
        assert_fails(&mut s, &m2, "protocol_violation");
    }
}

// ── END ──────────────────────────────────────────────────────────────────────

fn end(ch: &mut EncryptedChannel) -> Vec<u8> {
    let mut out = Vec::new();
    ch.seal_end(&mut out).unwrap();
    out
}

/// The bridge's END gives one `end` event after the data before it, and the session goes
/// on sending.
#[test]
fn bridge_end_gives_an_end_event_and_the_session_goes_on_sending() {
    for suite in [S1, S2] {
        for (before, cut) in [(&b""[..], 0), (b"", 28), (b"one", 0)] {
            let (mut s, mut bridge) = established(suite);
            let mut wire = Vec::new();
            let mut want = Vec::new();
            if !before.is_empty() {
                wire = record(&mut bridge, before);
                want.push(data(before));
            }
            wire.extend(end(&mut bridge));
            want.push(SessionEvent::End);
            assert_eq!(push(&mut s, &wire[..cut]), []);
            assert_eq!(push(&mut s, &wire[cut..]), want);
            assert_eq!(push(&mut s, b""), []);

            let up = s.seal(b"up").unwrap();
            assert_eq!(open(&mut bridge, &up), [b"up".to_vec()]);
            let up = s.end().unwrap();
            assert!(matches!(bridge.open_frame(&up), Ok(FrameResult::End)));
        }
    }
}

/// Nothing may follow the bridge's END, not even one byte of a record.
#[test]
fn anything_after_the_bridge_end_is_a_protocol_violation() {
    for suite in [S1, S2] {
        // The bridge's own channel refuses to seal after its END, so the records come from
        // a second bridge of the same session that has not finished.
        let later = |sealed: fn(&mut EncryptedChannel) -> Vec<u8>| {
            let mut other = established(suite).1;
            record(&mut other, b"in place of the END");
            sealed(&mut other)
        };
        for (what, tail) in [
            ("DATA", later(|ch| record(ch, b"late"))),
            ("KEY_ROTATE", later(|ch| rotate(ch, 1))),
            ("END", later(end)),
            ("one byte", vec![1]),
            ("an error frame", vec![4, 0, 0, 0, 1, 4]),
        ] {
            // In the same call, where the END is still reported, and in the next one.
            let (mut s, mut bridge) = established(suite);
            let wire = [end(&mut bridge), tail.clone()].concat();
            let message =
                assert_fails_after(&mut s, &wire, &[SessionEvent::End], "protocol_violation");
            assert!(
                message.contains("already sent its END"),
                "{what}: {message}"
            );
            let (mut s, mut bridge) = established(suite);
            assert_eq!(push(&mut s, &end(&mut bridge)), [SessionEvent::End]);
            assert_fails(&mut s, &tail, "protocol_violation");
        }
    }
}

/// An END that does not authenticate finishes nothing.
#[test]
fn forged_bridge_end_is_a_protocol_violation() {
    for suite in [S1, S2] {
        for i in 0..END_FRAME_LEN {
            let (mut s, mut bridge) = established(suite);
            let mut wire = end(&mut bridge);
            wire[i] ^= 0x80;
            assert_fails(&mut s, &wire, "protocol_violation");
        }
    }
}

/// `end` returns one END record; the session seals nothing more and goes on receiving,
/// without answering rotations.
#[test]
fn end_finishes_sending_and_the_session_goes_on_receiving() {
    for suite in [S1, S2] {
        let (mut s, mut bridge) = established(suite);
        let wire = [s.seal(b"last").unwrap(), s.end().unwrap()].concat();
        assert_eq!(wire.len(), 25 + 4 + 16 + END_FRAME_LEN);
        let (last, ended) = wire.split_at(wire.len() - END_FRAME_LEN);
        assert_eq!(open(&mut bridge, last), [b"last".to_vec()]);
        assert!(matches!(bridge.open_frame(ended), Ok(FrameResult::End)));

        for result in [s.seal(b"late"), s.seal(b""), s.end()] {
            let e = result.unwrap_err();
            assert_eq!(e.code(), "send_finished");
            assert_eq!(
                e.to_string(),
                "send_finished: this side already sent its END record; nothing may follow it"
            );
        }

        let down = record(&mut bridge, b"one");
        assert_eq!(push(&mut s, &down), [data(b"one")]);
        let rotation = rotate(&mut bridge, 1);
        assert_eq!(push(&mut s, &rotation), [], "no answer is owed");
        let down = [record(&mut bridge, b"two"), end(&mut bridge)].concat();
        assert_eq!(push(&mut s, &down), [data(b"two"), SessionEvent::End]);
    }
}

#[test]
fn end_before_established_fails_and_the_session_stays_usable() {
    for suite in [S1, S2] {
        let (mut s, m1) = begin(suite);
        let (m2, mut bridge) = respond(suite, 7, &m1);
        assert_eq!(s.end().unwrap_err().code(), "not_established");
        let events = push(&mut s, &m2);
        let [SessionEvent::Send(confirmation), SessionEvent::Established { .. }] = &events[..]
        else {
            panic!("{events:?}");
        };
        assert_eq!(open(&mut bridge, confirmation), [Vec::<u8>::new()]);
        let up = s.end().unwrap();
        assert!(matches!(bridge.open_frame(&up), Ok(FrameResult::End)));
    }
}

/// With the same key, random bytes, bridge bytes and data, the session writes the bytes
/// that the native client's handshake and record channel write.
#[test]
fn the_session_writes_the_bytes_of_the_native_client() {
    for suite in [S1, S2] {
        let r = &mut rng(1);
        let (mut s, mut written) = ClientSession::start(&pinned(suite), MAX, r).unwrap();
        let (m2, _) = respond(suite, 7, &written);
        for event in s.push(&m2, r) {
            if let SessionEvent::Send(bytes) = event {
                written.extend(bytes);
            }
        }
        written.extend(s.seal(b"data").unwrap());
        written.extend(s.end().unwrap());

        let (result, mut wire) = native(suite, &m2);
        let mut channel = result.unwrap().channel;
        run(async {
            channel.write_frame(&mut wire, b"data").await.unwrap();
            channel.send_end(&mut wire).await.unwrap();
        });
        assert!(written == wire, "{suite}");
    }
}

#[test]
fn oversized_length_is_refused_from_the_header_alone() {
    let header = |t: u8, len: usize| [&[t][..], &(len as u32).to_be_bytes()].concat();
    for suite in [S1, S2] {
        let hello = MessageType::ServerHello.max_body_len();
        for len in [hello + 1, u32::MAX as usize] {
            let (mut s, reason) = (begin(suite).0, ErrorReason::MalformedMessage);
            assert_refuses(&mut s, &header(2, len), "protocol_violation", reason);
        }
        assert_eq!(push(&mut begin(suite).0, &header(2, hello)), []);
        for len in [15, MAX + 17, u32::MAX as usize] {
            let mut s = established(suite).0;
            assert_fails(&mut s, &header(1, len), "protocol_violation");
        }
        let mut s = established(suite).0;
        assert_eq!(push(&mut s, &header(1, MAX + 16)), []);
    }
}

#[test]
fn replayed_reordered_and_flipped_records_are_refused_without_data() {
    for suite in [S1, S2] {
        // Replay, in a later call and in the same one.
        let (mut s, mut bridge) = established(suite);
        let one = record(&mut bridge, b"one");
        assert_eq!(push(&mut s, &one), [data(b"one")]);
        let message = assert_fails(&mut s, &one, "protocol_violation");
        assert!(message.contains("replay"), "{message}");
        let (mut s, mut bridge) = established(suite);
        let one = record(&mut bridge, b"one");
        let before = [data(b"one")];
        assert_fails_after(&mut s, &one.repeat(2), &before, "protocol_violation");

        // Reorder (the second record first) is a sequence gap.
        let (mut s, mut bridge) = established(suite);
        let one = record(&mut bridge, b"one");
        let two = record(&mut bridge, b"two");
        let message = assert_fails(&mut s, &two, "protocol_violation");
        assert!(message.contains("sequence gap"), "{message}");
        assert_fails(&mut s, &one, "session_dead");

        // A flipped byte in a DATA record (every header and tag byte) and in a KEY_ROTATE.
        // The payload length makes each flipped length byte announce a shorter or an
        // illegal record.
        for rotation in [false, true] {
            let sealed = |bridge: &mut EncryptedChannel| match rotation {
                false => record(bridge, &[5; 256 + 5]),
                true => rotate(bridge, 1),
            };
            let len = sealed(&mut established(suite).1).len();
            for_each_index(len, |i| {
                if (32..len - 16).contains(&i) && i % 32 != 0 {
                    return;
                }
                let (mut s, mut bridge) = established(suite);
                let mut wire = sealed(&mut bridge);
                wire[i] ^= 1;
                // 0x02 becomes 0x03 (an END whose tag is wrong), 0x01 becomes 0x00 (unknown).
                assert_fails(&mut s, &wire, "protocol_violation");
            });
        }
    }
}
