//! Protocol v2 transport (T4.3a, L54): handshake drivers over an in-memory
//! duplex stream, error frames, framed reads and the client key confirmation.

mod v2_common;

use std::time::Duration;

use latticeshield_crypto::channel::{ChannelRole, EncryptedChannel, FrameResult};
use latticeshield_crypto::handshake_v2::{
    server_respond, ClientConfig, ClientHandshake, HandshakeError, ServerConfig, ServerNext,
};
use latticeshield_crypto::keyfile::fingerprint;
use latticeshield_crypto::sig::{SigningKey, SERVER_HELLO_CONTEXT};
use latticeshield_crypto::suite::SuiteId;
use latticeshield_crypto::transport::{
    client_handshake, read_handshake_frame, server_handshake, Established, TransportError,
};
use latticeshield_crypto::wire::{ErrorReason, WireError};
use rand_core::OsRng;
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::time::timeout;
use v2_common::{auth_plaintext, key_id, seal_m3, ManualClient};

const MAX: usize = 64 * 1024;
const S1: SuiteId = SuiteId::X25519MlKem768;
const S2: SuiteId = SuiteId::P384MlKem1024;

fn key(suite: SuiteId, tag: u8) -> SigningKey {
    SigningKey::from_seed(suite.params().signature, &[tag; 32]).unwrap()
}

/// Client (offering `suite`, pinned to server key 1, holding client key 2) and
/// server (key 1; with `auth`, accepting client key 2 only).
fn configs(suite: SuiteId, auth: bool) -> (ClientConfig, ServerConfig) {
    let c = ClientConfig::new(
        vec![suite],
        key(suite, 1).verifying_key(),
        Some(key(suite, 2)),
    )
    .unwrap();
    let accepted = auth.then(|| vec![key(suite, 2).verifying_key()]);
    let s = ServerConfig::new(vec![suite], key(suite, 1), accepted).unwrap();
    (c, s)
}

fn pipe() -> (DuplexStream, DuplexStream) {
    duplex(64 * 1024)
}

/// Error frame with one reason byte.
fn error_frame(code: u8) -> [u8; 6] {
    [0x04, 0, 0, 0, 1, code]
}

/// Reads everything until the peer closes.
async fn rest(s: &mut DuplexStream) -> Vec<u8> {
    let mut v = Vec::new();
    s.read_to_end(&mut v).await.unwrap();
    v
}

async fn exactly(s: &mut DuplexStream, n: usize) -> Vec<u8> {
    let mut v = vec![0; n];
    s.read_exact(&mut v).await.unwrap();
    v
}

fn handshake_err(r: Result<Established, TransportError>) -> HandshakeError {
    match r {
        Err(TransportError::Handshake(e)) => e,
        o => panic!("expected a handshake error, got {o:?}"),
    }
}

fn peer_err(r: Result<Established, TransportError>) -> ErrorReason {
    match r {
        Err(TransportError::PeerReported(e)) => e,
        o => panic!("expected a peer-reported error, got {o:?}"),
    }
}

async fn send(ch: &mut EncryptedChannel, s: &mut DuplexStream, d: &[u8]) {
    ch.write_frame(s, d).await.unwrap();
}

async fn recv(ch: &mut EncryptedChannel, s: &mut DuplexStream) -> FrameResult {
    ch.read_frame(s).await.unwrap()
}

async fn data(ch: &mut EncryptedChannel, s: &mut DuplexStream) -> Vec<u8> {
    match recv(ch, s).await {
        FrameResult::Data(d) => d,
        o => panic!("expected Data, got {o:?}"),
    }
}

#[tokio::test]
async fn full_handshake_then_records_both_ways_and_after_rotation() {
    let (mut cr, mut sr) = (OsRng, OsRng);
    for suite in SuiteId::ALL {
        for auth in [false, true] {
            let tag = format!("{suite:?} auth={auth}");
            let (cc, sc) = configs(suite, auth);
            let (mut a, mut b) = pipe();
            let (c, s) = tokio::join!(
                client_handshake(&mut a, &cc, &mut cr, MAX),
                server_handshake(&mut b, &sc, &mut sr, MAX)
            );
            let (mut c, mut s) = (c.unwrap(), s.unwrap());
            assert_eq!((c.suite, s.suite), (suite, suite), "{tag}");
            assert_eq!((c.role, s.role), (ChannelRole::Client, ChannelRole::Server));
            let server_vk = key(suite, 1).verifying_key();
            let client_vk = key(suite, 2).verifying_key();
            assert_eq!(c.peer_key.as_ref(), Some(&server_vk), "{tag}");
            assert_eq!(c.peer_fingerprint, Some(fingerprint(&server_vk)), "{tag}");
            assert_eq!(s.peer_key, auth.then(|| client_vk.clone()), "{tag}");
            assert_eq!(s.peer_fingerprint, auth.then(|| fingerprint(&client_vk)));
            // The confirmation record is consumed: the first client record reads.
            send(&mut c.channel, &mut a, b"first").await;
            assert_eq!(data(&mut s.channel, &mut b).await, b"first", "{tag}");
            send(&mut s.channel, &mut b, b"reply").await;
            assert_eq!(data(&mut c.channel, &mut a).await, b"reply", "{tag}");
            let n = [7u8; 32];
            s.channel.send_key_rotate(&mut b, &n).await.unwrap();
            match recv(&mut c.channel, &mut a).await {
                FrameResult::KeyRotate(r) => assert_eq!(r, n),
                o => panic!("{tag}: {o:?}"),
            }
            // Caller rule: rotate our own direction once when behind.
            assert!(c.channel.send_epoch_behind());
            c.channel.send_key_rotate(&mut a, &n).await.unwrap();
            assert!(matches!(
                recv(&mut s.channel, &mut b).await,
                FrameResult::KeyRotate(_)
            ));
            assert!(!s.channel.send_epoch_behind());
            send(&mut c.channel, &mut a, b"c2s rotated").await;
            assert_eq!(data(&mut s.channel, &mut b).await, b"c2s rotated");
            send(&mut s.channel, &mut b, b"s2c rotated").await;
            assert_eq!(data(&mut c.channel, &mut a).await, b"s2c rotated");
        }
    }
}

/// What a client puts on the wire for suite 0x0002 without client
/// authentication: M1 (1708 bytes), then one empty DATA record at seq 0 (41).
#[tokio::test]
async fn client_sends_m1_then_one_empty_record_at_sequence_zero() {
    let mut cr = OsRng;
    let (cc, sc) = configs(S2, false);
    let (mut a, mut b) = pipe();
    let server = async {
        let m1 = read_handshake_frame(&mut b).await.unwrap();
        let resp = server_respond(&sc, &m1, &mut OsRng).unwrap();
        b.write_all(&resp.server_hello).await.unwrap();
        let rec = exactly(&mut b, 41).await;
        (m1, resp.server_hello, rec)
    };
    let (c, (m1, m2, rec)) = tokio::join!(client_handshake(&mut a, &cc, &mut cr, MAX), server);
    c.unwrap();
    assert_eq!((m1.len(), m2.len()), (1708, 6381));
    assert_eq!(&m1[..5], &[0x01, 0, 0, 0x06, 0xa7]);
    assert_eq!(&rec[..13], &[0x01, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&rec[13..25], &[0u8; 12], "nonce = seq 0 || epoch 0");
    drop(a);
    assert!(rest(&mut b).await.is_empty(), "nothing after the record");
}

#[tokio::test]
async fn no_acceptable_suite_is_reported_to_the_client() {
    let (mut cr, mut sr) = (OsRng, OsRng);
    // Server allows 0x0002 only; client offers 0x0001 only.
    let (cc, _) = configs(S1, false);
    let (_, sc) = configs(S2, false);
    let (mut a, mut b) = pipe();
    let (c, s) = tokio::join!(
        client_handshake(&mut a, &cc, &mut cr, MAX),
        server_handshake(&mut b, &sc, &mut sr, MAX)
    );
    assert_eq!(handshake_err(s), HandshakeError::NoAcceptableSuite);
    assert_eq!(peer_err(c), ErrorReason::NoAcceptableSuite);
    drop(b);
    assert!(rest(&mut a).await.is_empty(), "client sent no error back");

    // The exact bytes the server sends.
    let (mut a, mut b) = pipe();
    let (_hs, m1) = ClientHandshake::start(&cc, &mut OsRng).unwrap();
    a.write_all(&m1).await.unwrap();
    let s = server_handshake(&mut b, &sc, &mut sr, MAX).await;
    assert_eq!(handshake_err(s), HandshakeError::NoAcceptableSuite);
    drop(b);
    assert_eq!(rest(&mut a).await, error_frame(1));
}

#[tokio::test]
async fn malformed_m1_gets_the_malformed_error_frame() {
    let mut sr = OsRng;
    let (_, sc) = configs(S2, false);
    let (mut a, mut b) = pipe();
    // Version 2, zero suites offered.
    a.write_all(&[0x01, 0, 0, 0, 2, 2, 0]).await.unwrap();
    let s = server_handshake(&mut b, &sc, &mut sr, MAX).await;
    assert_eq!(
        handshake_err(s),
        HandshakeError::Malformed(WireError::EmptySuiteOffer)
    );
    drop(b);
    assert_eq!(rest(&mut a).await, error_frame(3));
}

#[tokio::test]
async fn rejected_server_signature_is_reported_to_the_server() {
    let (mut cr, mut sr) = (OsRng, OsRng);
    for suite in SuiteId::ALL {
        // The client pins key 9; the server signs with key 1.
        let cc = ClientConfig::new(vec![suite], key(suite, 9).verifying_key(), None).unwrap();
        let (_, sc) = configs(suite, false);
        let (mut a, mut b) = pipe();
        let server = async {
            let m1 = read_handshake_frame(&mut b).await.unwrap();
            let resp = server_respond(&sc, &m1, &mut OsRng).unwrap();
            b.write_all(&resp.server_hello).await.unwrap();
            exactly(&mut b, 6).await
        };
        let (c, got) = tokio::join!(client_handshake(&mut a, &cc, &mut cr, MAX), server);
        assert_eq!(handshake_err(c), HandshakeError::ServerAuthenticationFailed);
        assert_eq!(got, error_frame(4), "{suite:?}");
        drop(a);
        assert!(rest(&mut b).await.is_empty(), "{suite:?}: one frame only");

        // A real server reads the error frame where the confirmation belongs.
        for auth in [false, true] {
            let (_, sc) = configs(suite, auth);
            let (mut a, mut b) = pipe();
            let (c, s) = tokio::join!(
                client_handshake(&mut a, &cc, &mut cr, MAX),
                server_handshake(&mut b, &sc, &mut sr, MAX)
            );
            assert_eq!(handshake_err(c), HandshakeError::ServerAuthenticationFailed);
            assert_eq!(peer_err(s), ErrorReason::AuthenticationFailed, "{auth}");
        }
    }
}

#[tokio::test]
async fn bad_client_signature_and_unknown_key_id_fail_with_authentication_failed() {
    let (mut cr, mut sr) = (OsRng, OsRng);
    let suite = S1;
    let (_, sc) = configs(suite, true);
    // Known key id, signature under the wrong context.
    let (mut a, mut b) = pipe();
    let client = async {
        let mc = ManualClient::start(suite, &mut OsRng);
        let m1 = mc.m1.clone();
        a.write_all(&m1).await.unwrap();
        let m2 = read_handshake_frame(&mut a).await.unwrap();
        let (th, k) = mc.complete(&m2);
        let ck = key(suite, 2);
        let id = key_id(&ck.verifying_key());
        let pt = auth_plaintext(id, &ck, &m1, &m2, SERVER_HELLO_CONTEXT, &mut OsRng);
        a.write_all(&seal_m3(suite, k, &th, &pt)).await.unwrap();
        exactly(&mut a, 6).await
    };
    let (got, s) = tokio::join!(client, server_handshake(&mut b, &sc, &mut sr, MAX));
    assert_eq!(handshake_err(s), HandshakeError::ClientAuthenticationFailed);
    assert_eq!(got, error_frame(4));

    // Unknown key id: a real client holding a key the server does not accept.
    let cc = ClientConfig::new(
        vec![suite],
        key(suite, 1).verifying_key(),
        Some(key(suite, 5)),
    )
    .unwrap();
    let (mut a, mut b) = pipe();
    let (c, s) = tokio::join!(
        client_handshake(&mut a, &cc, &mut cr, MAX),
        server_handshake(&mut b, &sc, &mut sr, MAX)
    );
    assert_eq!(handshake_err(s), HandshakeError::ClientAuthenticationFailed);
    // The client finished its side; the server's verdict waits on its stream.
    // What the client sees: its next read fails on the error frame's type byte.
    let mut est = c.unwrap();
    drop(b);
    let e = est.channel.read_frame(&mut a).await.unwrap_err();
    assert!(
        matches!(&e, latticeshield_crypto::FrameError::Invalid(m) if m == "unknown frame type: 0x04"),
        "{e:?}"
    );
    assert_eq!(rest(&mut a).await, error_frame(4)[1..]);
}

#[tokio::test]
async fn received_error_frames_are_peer_reported_errors() {
    let mut cr = OsRng;
    let (cc, _) = configs(S2, false);
    for (code, want) in [
        (5, ErrorReason::ClientAuthRequired),
        (2, ErrorReason::UnsupportedVersion),
        (0x77, ErrorReason::Unknown(0x77)),
    ] {
        let (mut a, mut b) = pipe();
        let peer = async {
            read_handshake_frame(&mut b).await.unwrap();
            b.write_all(&error_frame(code)).await.unwrap();
        };
        let (c, ()) = tokio::join!(client_handshake(&mut a, &cc, &mut cr, MAX), peer);
        let e = c.unwrap_err();
        assert!(
            matches!(e, TransportError::PeerReported(r) if r == want),
            "{e:?}"
        );
        drop(a);
        assert!(rest(&mut b).await.is_empty(), "no frame sent back");
    }
}

#[tokio::test]
async fn peer_closing_mid_frame_is_an_io_error() {
    let (mut cr, mut sr) = (OsRng, OsRng);
    let (cc, sc) = configs(S2, false);
    let (mut a, mut b) = pipe();
    let peer = async move {
        read_handshake_frame(&mut b).await.unwrap();
        b.write_all(&[0x02, 0, 0, 0x10, 0, 1, 2, 3]).await.unwrap();
    };
    let (c, ()) = tokio::join!(client_handshake(&mut a, &cc, &mut cr, MAX), peer);
    let e = c.unwrap_err();
    assert!(
        matches!(&e, TransportError::Io(io) if io.kind() == std::io::ErrorKind::UnexpectedEof),
        "{e:?}"
    );
    // Same on the server, mid-header.
    let (mut a, mut b) = pipe();
    a.write_all(&[0x01, 0]).await.unwrap();
    drop(a);
    let e = server_handshake(&mut b, &sc, &mut sr, MAX)
        .await
        .unwrap_err();
    assert!(matches!(e, TransportError::Io(_)), "{e:?}");
}

#[tokio::test]
async fn oversized_header_is_rejected_after_five_bytes() {
    let mut sr = OsRng;
    let (_, sc) = configs(S2, false);
    // The writer stays open: reading past the header would block forever.
    let (mut a, mut b) = pipe();
    a.write_all(&[0x01, 0xff, 0xff, 0xff, 0xff]).await.unwrap();
    let r = timeout(Duration::from_secs(5), read_handshake_frame(&mut b))
        .await
        .expect("read past the header");
    assert!(
        matches!(
            r,
            Err(TransportError::Handshake(HandshakeError::Malformed(
                WireError::BodyTooLong { .. }
            )))
        ),
        "{r:?}"
    );
    let (mut a, mut b) = pipe();
    a.write_all(&[0x01, 0, 0, 0x34, 0x4b]).await.unwrap(); // 13387 = limit + 1
    let s = timeout(
        Duration::from_secs(5),
        server_handshake(&mut b, &sc, &mut sr, MAX),
    )
    .await
    .expect("read past the header");
    assert!(matches!(
        handshake_err(s),
        HandshakeError::Malformed(WireError::BodyTooLong { .. })
    ));
    assert_eq!(exactly(&mut a, 6).await, error_frame(3));
}

/// A client that runs the handshake by hand and stops before the record;
/// returns its channel and stream.
async fn client_without_confirmation(cc: &ClientConfig, a: &mut DuplexStream) -> EncryptedChannel {
    let (hs, m1) = ClientHandshake::start(cc, &mut OsRng).unwrap();
    a.write_all(&m1).await.unwrap();
    let m2 = read_handshake_frame(a).await.unwrap();
    let fin = hs.finish(&m2, &mut OsRng).unwrap();
    if let Some(m3) = &fin.client_auth {
        a.write_all(m3).await.unwrap();
    }
    let s = fin.session;
    let (suite, role) = (s.suite(), s.role());
    let (c2s, s2c) = s.into_traffic_keys();
    EncryptedChannel::new_v2(suite, role, c2s, s2c, MAX).unwrap()
}

#[tokio::test]
async fn server_waits_for_the_confirmation_record() {
    let mut sr = OsRng;
    for auth in [false, true] {
        let (cc, sc) = configs(S1, auth);
        let (mut a, mut b) = pipe();
        let server = timeout(
            Duration::from_millis(500),
            server_handshake(&mut b, &sc, &mut sr, MAX),
        );
        let (_ch, s) = tokio::join!(client_without_confirmation(&cc, &mut a), server);
        assert!(
            s.is_err(),
            "auth={auth}: server returned without the record"
        );
    }
}

#[tokio::test]
async fn a_wrong_first_record_fails_with_the_authentication_error() {
    let mut sr = OsRng;
    enum First {
        NonEmpty,
        KeyRotate,
        SecondRecordOnly,
        Garbage,
    }
    for auth in [false, true] {
        for first in [
            First::NonEmpty,
            First::KeyRotate,
            First::SecondRecordOnly,
            First::Garbage,
        ] {
            let (cc, sc) = configs(S1, auth);
            let (mut a, mut b) = pipe();
            let client = async {
                let mut ch = client_without_confirmation(&cc, &mut a).await;
                match first {
                    First::NonEmpty => send(&mut ch, &mut a, b"x").await,
                    First::KeyRotate => ch.send_key_rotate(&mut a, &[1; 32]).await.unwrap(),
                    First::SecondRecordOnly => {
                        ch.write_frame(&mut Vec::new(), &[]).await.unwrap();
                        send(&mut ch, &mut a, &[]).await;
                    }
                    First::Garbage => {
                        let mut g = vec![0x01, 0, 0, 0, 16];
                        g.extend([0u8; 36]);
                        a.write_all(&g).await.unwrap();
                    }
                }
            };
            let ((), s) = tokio::join!(client, server_handshake(&mut b, &sc, &mut sr, MAX));
            assert_eq!(handshake_err(s), HandshakeError::ClientAuthenticationFailed);
            drop(b);
            assert!(
                rest(&mut a).await.is_empty(),
                "no error frame after a session"
            );
        }
    }
}

const LIMIT: Duration = Duration::from_secs(10);

#[tokio::test]
async fn handshake_over_one_and_seven_byte_pipes() {
    let (mut cr, mut sr) = (OsRng, OsRng);
    for cap in [1, 7] {
        for auth in [false, true] {
            let (cc, sc) = configs(S1, auth);
            let (mut a, mut b) = duplex(cap);
            let both = async {
                tokio::join!(
                    client_handshake(&mut a, &cc, &mut cr, MAX),
                    server_handshake(&mut b, &sc, &mut sr, MAX)
                )
            };
            let (c, s) = timeout(LIMIT, both).await.expect("handshake hung");
            let (mut c, mut s) = (c.unwrap(), s.unwrap());
            let w = async { send(&mut c.channel, &mut a, b"tiny pipe").await };
            let r = async { data(&mut s.channel, &mut b).await };
            let ((), got) = timeout(LIMIT, async { tokio::join!(w, r) }).await.unwrap();
            assert_eq!(got, b"tiny pipe", "cap={cap} auth={auth}");
        }
    }
}

#[tokio::test]
async fn truncated_m2_waits_while_open_and_fails_with_eof_once_closed() {
    let mut cr = OsRng;
    let (cc, sc) = configs(S1, false);
    let (mut a, mut b) = pipe();
    let mut client = Box::pin(client_handshake(&mut a, &cc, &mut cr, MAX));
    let peer = async {
        let m1 = read_handshake_frame(&mut b).await.unwrap();
        let m2 = server_respond(&sc, &m1, &mut OsRng).unwrap().server_hello;
        b.write_all(&m2[..m2.len() - 1]).await.unwrap();
    };
    let (pending, ()) = tokio::join!(timeout(Duration::from_millis(300), &mut client), peer);
    assert!(pending.is_err(), "client returned on a truncated M2");
    drop(b);
    let e = timeout(LIMIT, client).await.unwrap().unwrap_err();
    assert!(
        matches!(&e, TransportError::Io(io) if io.kind() == std::io::ErrorKind::UnexpectedEof),
        "{e:?}"
    );
}

#[tokio::test]
async fn a_replayed_confirmation_record_is_rejected_later() {
    let mut cr = OsRng;
    let (cc, sc) = configs(S1, false);
    let (mut a, mut b) = pipe();
    let server = async {
        let m1 = read_handshake_frame(&mut b).await.unwrap();
        let resp = server_respond(&sc, &m1, &mut OsRng).unwrap();
        b.write_all(&resp.server_hello).await.unwrap();
        let ServerNext::Done(session) = resp.next else {
            panic!("no client auth expected")
        };
        let (suite, role) = (session.suite(), session.role());
        let (c2s, s2c) = session.into_traffic_keys();
        let ch = EncryptedChannel::new_v2(suite, role, c2s, s2c, MAX).unwrap();
        (ch, exactly(&mut b, 41).await)
    };
    let (c, (mut sch, confirm)) = timeout(LIMIT, async {
        tokio::join!(client_handshake(&mut a, &cc, &mut cr, MAX), server)
    })
    .await
    .unwrap();
    let mut c = c.unwrap();
    let mut cur = std::io::Cursor::new(confirm.clone());
    assert!(matches!(sch.read_frame(&mut cur).await, Ok(FrameResult::Data(d)) if d.is_empty()));
    send(&mut c.channel, &mut a, b"app").await;
    assert_eq!(data(&mut sch, &mut b).await, b"app");
    let e = sch
        .read_frame(&mut std::io::Cursor::new(confirm))
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            latticeshield_crypto::FrameError::Replay {
                received: 0,
                last_seen: 1
            }
        ),
        "{e:?}"
    );
}

#[tokio::test]
async fn oversized_frame_at_the_confirmation_is_rejected_from_its_header() {
    let mut sr = OsRng;
    for header in [
        [0x01, 0, 0, 0x10, 0],
        [0x01, 0, 0, 0, 17],
        [0x01, 0, 0, 0, 15],
        [0x02, 0, 0, 0, 0],
    ] {
        let (cc, sc) = configs(S1, false);
        let (mut a, mut b) = pipe();
        let client = async {
            let _ch = client_without_confirmation(&cc, &mut a).await;
            // The body never comes and the stream stays open.
            a.write_all(&header).await.unwrap();
            a
        };
        let (mut a, s) = timeout(LIMIT, async {
            tokio::join!(client, server_handshake(&mut b, &sc, &mut sr, MAX))
        })
        .await
        .expect("server read past the header");
        assert_eq!(handshake_err(s), HandshakeError::ClientAuthenticationFailed);
        drop(b);
        assert!(
            rest(&mut a).await.is_empty(),
            "{header:?}: bytes written back"
        );
    }
}

/// Deterministic xorshift for the sweep.
fn next(x: &mut u64) -> u64 {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    *x
}

#[tokio::test]
async fn mutated_m1_never_hangs_the_server() {
    let mut sr = OsRng;
    let (cc, sc) = configs(S1, false);
    let (_hs, m1) = ClientHandshake::start(&cc, &mut OsRng).unwrap();
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    for i in 0..300 {
        let mut m = m1.clone();
        if i % 3 == 0 {
            m.truncate((next(&mut x) as usize) % m.len());
        } else {
            let at = (next(&mut x) as usize) % m.len();
            m[at] ^= 1 << (next(&mut x) % 8);
        }
        let (mut a, mut b) = pipe();
        a.write_all(&m).await.unwrap();
        a.shutdown().await.unwrap();
        let r = timeout(LIMIT, server_handshake(&mut b, &sc, &mut sr, MAX))
            .await
            .unwrap_or_else(|_| panic!("input {i} hung"));
        assert!(r.is_err(), "input {i} accepted");
    }
}
