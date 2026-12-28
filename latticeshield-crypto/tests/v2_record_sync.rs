//! Synchronous record API (`seal_frame`, `seal_key_rotate`, `open_frame`): the
//! shared vectors, the errors, and (feature `transport`) equality with the async
//! functions. Runs without default features too, as the browser module uses it.
use latticeshield_crypto::channel::complete_frame_len;
use latticeshield_crypto::schedule::{CombinerInput, KeySchedule};
use latticeshield_crypto::suite::SuiteId;
use latticeshield_crypto::ChannelRole::{self, Client, Server};
use latticeshield_crypto::{EncryptedChannel, FrameError, FrameResult};

const MAX: usize = 64 * 1024;
const SALT: [u8; 32] = [0xA1; 32];
const SCHEDULE: &str = include_str!("vectors/v2_key_schedule.json");
const RECORDS: &str = include_str!("vectors/v2_record_layer.json");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The string value of `name` in the first object of `obj` that has it.
fn get<'a>(obj: &'a str, name: &str) -> &'a str {
    let needle = format!("\"{name}\": \"");
    let start = obj.find(&needle).unwrap() + needle.len();
    &obj[start..start + obj[start..].find('"').unwrap()]
}

/// `doc` from the object of `suite` up to the next suite.
fn suite_obj(doc: &str, suite: SuiteId) -> &str {
    let id = format!("\"suite_id\": \"{:04x}\"", suite.wire_id());
    let rest = &doc[doc.find(&id).unwrap()..];
    let end = rest[1..].find("\"suite_id\"").map_or(rest.len(), |e| e + 1);
    &rest[..end]
}

fn ch(suite: SuiteId, role: ChannelRole) -> EncryptedChannel {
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
    let (c2s, s2c) = KeySchedule::derive(
        suite,
        &input,
        &nonce("client_nonce"),
        &nonce("server_nonce"),
        &unhex(get(v, "transcript_hash")),
    )
    .unwrap()
    .into_traffic_keys();
    EncryptedChannel::new_v2(suite, role, c2s, s2c, MAX).unwrap()
}

fn seal(c: &mut EncryptedChannel, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    c.seal_frame(data, &mut out).unwrap();
    out
}

fn rotate(c: &mut EncryptedChannel, salt: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::new();
    c.seal_key_rotate(salt, &mut out).unwrap();
    out
}

fn open_data(c: &mut EncryptedChannel, frame: &[u8]) -> Vec<u8> {
    match c.open_frame(frame) {
        Ok(FrameResult::Data(d)) => d,
        o => panic!("expected Data, got {o:?}"),
    }
}

fn open_rotate(c: &mut EncryptedChannel, frame: &[u8]) -> [u8; 32] {
    match c.open_frame(frame) {
        Ok(FrameResult::KeyRotate(s)) => s,
        o => panic!("expected KeyRotate, got {o:?}"),
    }
}

#[test]
fn shared_vectors_are_reproduced_by_the_synchronous_api() {
    for suite in SuiteId::ALL {
        let (mut c, mut s) = (ch(suite, Client), ch(suite, Server));
        // Every frame of a direction is appended to one queue, as the relays do.
        let (mut c2s, mut s2c) = (Vec::new(), Vec::new());
        let records: Vec<&str> = suite_obj(RECORDS, suite)
            .split("\"dir\": ")
            .skip(1)
            .collect();
        assert_eq!(records.len(), 10, "{suite:?}");
        let mut rotations = 0;
        for r in records {
            let (pt, rec) = (unhex(get(r, "plaintext")), unhex(get(r, "record")));
            let (tx, rx, queue) = if r.starts_with("\"c2s\"") {
                (&mut c, &mut s, &mut c2s)
            } else {
                (&mut s, &mut c, &mut s2c)
            };
            let before = queue.clone();
            if get(r, "kind") == "key_rotate" {
                let salt: [u8; 32] = pt.try_into().unwrap();
                tx.seal_key_rotate(&salt, queue).unwrap();
                assert_eq!(open_rotate(rx, &rec), salt, "{suite:?}");
                rotations += 1;
            } else {
                tx.seal_frame(&pt, queue).unwrap();
                assert_eq!(open_data(rx, &rec), pt, "{suite:?}");
            }
            assert_eq!(*queue, [before, rec].concat(), "{suite:?} {r}");
        }
        assert_eq!(rotations, 2, "{suite:?}");
        // The queues split back into the frames with `complete_frame_len`.
        for (queue, role) in [(&c2s, Server), (&s2c, Client)] {
            let (mut rx, mut rest) = (ch(suite, role), &queue[..]);
            while let Some(n) = complete_frame_len(rest, MAX).unwrap() {
                rx.open_frame(&rest[..n]).unwrap();
                rest = &rest[n..];
            }
            assert!(rest.is_empty(), "{suite:?}");
        }
    }
}

/// A receiver that accepted one record, and the peer's next frames.
struct Next {
    rx: EncryptedChannel,
    replayed: Vec<u8>,
    data: Vec<u8>,
    rotate: Vec<u8>,
    after: Vec<u8>,
}

fn next(suite: SuiteId) -> Next {
    let (mut tx, mut rx) = (ch(suite, Client), ch(suite, Server));
    let replayed = seal(&mut tx, b"first");
    assert_eq!(open_data(&mut rx, &replayed), b"first");
    Next {
        rx,
        replayed,
        data: seal(&mut tx, b"next"),
        rotate: rotate(&mut tx, &SALT),
        after: seal(&mut tx, b"after"),
    }
}

/// Neither direction of `n.rx` moved: it still opens the peer's next frames across
/// a rotation, and seals what a receiver that never saw the bad frame seals.
fn assert_unchanged(suite: SuiteId, mut n: Next, tag: &str) {
    assert!(!n.rx.send_epoch_behind(), "{tag}");
    assert_eq!(open_data(&mut n.rx, &n.data), b"next", "{tag}");
    assert_eq!(open_rotate(&mut n.rx, &n.rotate), SALT, "{tag}");
    assert_eq!(open_data(&mut n.rx, &n.after), b"after", "{tag}");
    let mut control = ch(suite, Server);
    assert_eq!(
        seal(&mut n.rx, b"reply"),
        seal(&mut control, b"reply"),
        "{tag}"
    );
}

fn with_last_byte_flipped(frame: &[u8]) -> Vec<u8> {
    let mut f = frame.to_vec();
    *f.last_mut().unwrap() ^= 1;
    f
}

/// `(name, frame, Debug form of the error)` for frames refused without any effect.
fn rejected(suite: SuiteId) -> Vec<(String, Vec<u8>, String)> {
    let n = next(suite);
    let eof = || {
        let e = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "early eof");
        format!("{:?}", FrameError::Io(e))
    };
    let replay = format!(
        "{:?}",
        FrameError::Replay {
            received: 0,
            last_seen: 0
        }
    );
    let invalid = |m: String| format!("{:?}", FrameError::Invalid(m));
    let mut out = Vec::new();
    for (kind, frame) in [("DATA", &n.data), ("KEY_ROTATE", &n.rotate)] {
        for cut in 0..frame.len() {
            let name = format!("{kind} truncated to {cut}");
            out.push((name, frame[..cut].to_vec(), eof()));
        }
    }
    // The replay is detected as soon as the sequence number is complete.
    for cut in 0..=n.replayed.len() {
        let want = if cut < 13 { eof() } else { replay.clone() };
        out.push((
            format!("replay cut to {cut}"),
            n.replayed[..cut].to_vec(),
            want,
        ));
    }
    out.push((
        "DATA tag flipped".into(),
        with_last_byte_flipped(&n.data),
        format!("{:?}", FrameError::AeadFailure),
    ));
    for t in [0x00u8, 0x05, 0x04, 0xff] {
        let mut frame = n.data.clone();
        frame[0] = t;
        out.push((
            format!("type {t}"),
            frame,
            invalid(format!("unknown frame type: {t:#04x}")),
        ));
    }
    for len in [0, 15, MAX + 17] {
        let mut frame = n.data.clone();
        frame[1..5].copy_from_slice(&(len as u32).to_be_bytes());
        out.push((
            format!("len {len}"),
            frame,
            invalid(format!("frame len invalido: {len}")),
        ));
    }
    out
}

#[test]
fn open_frame_rejects_without_changing_state() {
    for suite in SuiteId::ALL {
        for (name, frame, want) in rejected(suite) {
            let tag = format!("{suite:?} {name}");
            let mut n = next(suite);
            let e = n.rx.open_frame(&frame).unwrap_err();
            assert_eq!(format!("{e:?}"), want, "{tag}");
            assert_unchanged(suite, n, &tag);
        }
        // A KEY_ROTATE is refused the same way, and does not re-key.
        let (mut tx, mut rx) = (ch(suite, Client), ch(suite, Server));
        let kr = rotate(&mut tx, &SALT);
        let e = rx.open_frame(&with_last_byte_flipped(&kr)).unwrap_err();
        assert!(matches!(e, FrameError::AeadFailure), "{suite:?}: {e:?}");
        assert!(!rx.send_epoch_behind());
        assert_eq!(open_rotate(&mut rx, &kr), SALT);
        assert!(rx.send_epoch_behind());
    }
}

#[test]
fn open_frame_rejects_trailing_bytes_without_changing_state() {
    for suite in SuiteId::ALL {
        for extra in [1, 61] {
            let mut n = next(suite);
            let frame = [&n.data[..], &vec![1; extra]].concat();
            let e = n.rx.open_frame(&frame).unwrap_err();
            assert!(
                matches!(&e, FrameError::Invalid(m) if *m == format!("{extra} bytes after the frame")),
                "{suite:?}: {e:?}"
            );
            assert_unchanged(suite, n, &format!("{suite:?} DATA + {extra}"));

            let (mut tx, mut rx) = (ch(suite, Client), ch(suite, Server));
            let kr = rotate(&mut tx, &SALT);
            let e = rx
                .open_frame(&[&kr[..], &vec![1; extra]].concat())
                .unwrap_err();
            assert!(
                matches!(&e, FrameError::Invalid(m) if *m == format!("{extra} bytes after the frame")),
                "{suite:?}: {e:?}"
            );
            assert!(!rx.send_epoch_behind());
            assert_eq!(open_rotate(&mut rx, &kr), SALT);
        }
    }
}

/// A gap is an authenticated record, so (as in `read_frame`) the error is sticky:
/// nothing is delivered any more, not even the skipped record. Sending is untouched.
#[test]
fn open_frame_sequence_gap_is_sticky() {
    for suite in SuiteId::ALL {
        for gap_is_rotation in [false, true] {
            let mut n = next(suite);
            let (frame, received) = if gap_is_rotation {
                (n.rotate.clone(), 2)
            } else {
                let mut tx = ch(suite, Client);
                seal(&mut tx, b"first");
                seal(&mut tx, b"next");
                (seal(&mut tx, b"skips one"), 2)
            };
            for f in [&frame, &n.data, &n.rotate, &n.after, &vec![0xff], &vec![]] {
                match n.rx.open_frame(f) {
                    Err(FrameError::SequenceGap {
                        expected: 1,
                        received: r,
                    }) => assert_eq!(r, received, "{suite:?}"),
                    o => panic!("{suite:?}: {o:?}"),
                }
            }
            assert!(!n.rx.send_epoch_behind(), "the KEY_ROTATE was not applied");
            assert_eq!(
                seal(&mut n.rx, b"reply"),
                seal(&mut ch(suite, Server), b"reply")
            );
        }
    }
}

/// The refusal of a payload over the channel's limit, as `seal_frame` words it.
fn over_limit(len: usize) -> String {
    format!("payload of {len} bytes exceeds the channel limit of {MAX} bytes")
}

/// A record the peer would refuse is not sealed: no sequence number is consumed, so
/// the next valid record is the one the peer expects.
#[test]
fn seal_frame_refuses_a_payload_over_the_limit() {
    for suite in SuiteId::ALL {
        let (mut tx, mut rx) = (ch(suite, Client), ch(suite, Server));
        let mut out = Vec::new();
        tx.seal_frame(b"first", &mut out).unwrap();
        assert_eq!(open_data(&mut rx, &out), b"first");
        let before = out.clone();
        for len in [MAX + 1, 2 * MAX] {
            let e = tx.seal_frame(&vec![7; len], &mut out).unwrap_err();
            assert!(
                matches!(&e, FrameError::Invalid(m) if *m == over_limit(len)),
                "{suite:?}: {e:?}"
            );
            assert_eq!(out, before, "{suite:?}");
        }
        // The limit itself is allowed, and is the peer's next sequence.
        let largest = vec![7; MAX];
        let frame = seal(&mut tx, &largest);
        assert_eq!(frame[5..13], 1u64.to_be_bytes());
        assert_eq!(open_data(&mut rx, &frame), largest, "{suite:?}");
        let kr = rotate(&mut tx, &SALT);
        assert_eq!(open_rotate(&mut rx, &kr), SALT);
        let last = seal(&mut tx, b"last");
        assert_eq!(open_data(&mut rx, &last), b"last");
    }
}

#[test]
fn open_frame_rejects_a_wrong_carried_nonce_without_changing_state() {
    // DATA: type 1 | len 4 | seq 8 | nonce (seq 8 | epoch 4). KEY_ROTATE: type 1 | nonce.
    for suite in SuiteId::ALL {
        let good = next(suite);
        for (name, frame, at, seq) in [
            ("DATA, sequence field", &good.data, 12, 9),
            ("DATA, sequence in the nonce", &good.data, 20, 1),
            ("DATA, epoch in the nonce", &good.data, 24, 1),
            ("KEY_ROTATE, epoch in the nonce", &good.rotate, 12, 2),
        ] {
            let tag = format!("{suite:?} {name}");
            let mut frame = frame.clone();
            frame[at] ^= 8;
            let mut n = next(suite);
            let e = n.rx.open_frame(&frame).unwrap_err();
            let want = format!("nonce mismatch for seq {seq} at epoch 0");
            assert!(
                matches!(&e, FrameError::Invalid(m) if *m == want),
                "{tag}: {e:?}"
            );
            assert_unchanged(suite, n, &tag);
        }
    }
}

#[cfg(feature = "transport")]
mod against_async {
    use super::*;
    use std::collections::HashSet;
    use std::future::Future;
    use std::io::ErrorKind;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;

    /// Fails instead of hanging when a future never completes.
    async fn within<F: Future>(f: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(120), f)
            .await
            .expect("timed out")
    }

    /// Same script on a pair driven by the async functions and a pair driven by the
    /// synchronous ones; every frame is read by the other pair's receiver.
    #[tokio::test]
    async fn async_and_synchronous_frames_are_identical_and_interoperate() {
        // `None` is a rotation of the direction, `Some` a DATA record.
        let big = vec![0x5a; MAX];
        let script: [(ChannelRole, Option<&[u8]>); 14] = [
            (Client, Some(b"")),
            (Client, Some(b"hello")),
            (Server, Some(b"welcome")),
            (Server, None),
            (Client, Some(b"before the answer")),
            (Client, None),
            (Server, Some(&big)),
            (Client, Some(b"epoch 1")),
            (Client, None),
            (Client, None),
            (Server, Some(b"still epoch 1")),
            (Server, None),
            (Client, Some(&big)),
            (Server, Some(b"end")),
        ];
        for suite in SuiteId::ALL {
            let (mut ac, mut as_) = (ch(suite, Client), ch(suite, Server));
            let (mut sc, mut ss) = (ch(suite, Client), ch(suite, Server));
            for (i, (from, step)) in script.iter().enumerate() {
                let tag = format!("{suite:?} step {i}");
                let (a_tx, a_rx, s_tx, s_rx) = if *from == Client {
                    (&mut ac, &mut as_, &mut sc, &mut ss)
                } else {
                    (&mut as_, &mut ac, &mut ss, &mut sc)
                };
                let salt = [i as u8; 32];
                let mut wire = Vec::new();
                let sealed = match step {
                    Some(d) => {
                        a_tx.write_frame(&mut wire, d).await.unwrap();
                        seal(s_tx, d)
                    }
                    None => {
                        a_tx.send_key_rotate(&mut wire, &salt).await.unwrap();
                        rotate(s_tx, &salt)
                    }
                };
                assert_eq!(wire, sealed, "{tag}");
                let mut unread = &sealed[..];
                let read = a_rx.read_frame(&mut unread).await.unwrap();
                assert!(unread.is_empty(), "{tag}");
                let opened = s_rx.open_frame(&wire).unwrap();
                for got in [read, opened] {
                    match (got, step) {
                        (FrameResult::Data(got), Some(d)) => assert_eq!(got, *d, "{tag}"),
                        (FrameResult::KeyRotate(got), None) => assert_eq!(got, salt, "{tag}"),
                        (got, _) => panic!("{tag}: {got:?}"),
                    }
                }
                for (a, s) in [(&ac, &sc), (&as_, &ss)] {
                    assert_eq!(a.send_epoch_behind(), s.send_epoch_behind(), "{tag}");
                }
            }
        }
    }

    #[tokio::test]
    async fn read_frame_gives_the_same_errors() {
        for suite in SuiteId::ALL {
            for (name, frame, want) in rejected(suite) {
                let tag = format!("{suite:?} {name}");
                let mut n = next(suite);
                let e = n.rx.read_frame(&mut &frame[..]).await.unwrap_err();
                assert_eq!(format!("{e:?}"), want, "{tag}");
                assert_unchanged(suite, n, &tag);
            }
            // The one difference: a stream may hold more than one frame, so
            // `read_frame` leaves what follows instead of refusing it.
            let mut n = next(suite);
            let two = [&n.data[..], &[1]].concat();
            let mut stream = &two[..];
            n.rx.read_frame(&mut stream).await.unwrap();
            assert_eq!(stream, [1]);
        }
    }

    #[tokio::test]
    async fn write_frame_refuses_a_payload_over_the_limit_and_writes_nothing() {
        for suite in SuiteId::ALL {
            let (mut tx, mut rx) = (ch(suite, Client), ch(suite, Server));
            let mut wire = Vec::new();
            let e = within(tx.write_frame(&mut wire, &vec![7; MAX + 1]))
                .await
                .unwrap_err();
            assert!(
                matches!(&e, FrameError::Invalid(m) if *m == over_limit(MAX + 1)),
                "{suite:?}: {e:?}"
            );
            assert!(wire.is_empty(), "{suite:?}");
            within(tx.write_frame(&mut wire, b"next")).await.unwrap();
            assert_eq!(open_data(&mut rx, &wire), b"next", "{suite:?}");
        }
    }

    /// Takes `left` bytes; then every write and flush fails, or stays pending.
    struct StopsAfter {
        left: usize,
        pending: bool,
        written: Vec<u8>,
    }

    impl StopsAfter {
        fn stop<T>(&self) -> Poll<std::io::Result<T>> {
            if self.pending {
                Poll::Pending
            } else {
                Poll::Ready(Err(ErrorKind::BrokenPipe.into()))
            }
        }
    }

    impl tokio::io::AsyncWrite for StopsAfter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let n = buf.len().min(self.left);
            if n == 0 {
                return self.stop();
            }
            self.left -= n;
            self.written.extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.stop()
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn an_unfinished_send_consumes_its_seq_and_does_not_rekey() {
        for suite in SuiteId::ALL {
            for rotation in [false, true] {
                let mut reference = ch(suite, Client);
                let full = if rotation {
                    rotate(&mut reference, &SALT)
                } else {
                    seal(&mut reference, b"unfinished")
                };
                // Stopping at `full.len()` means every byte went out but the flush did not.
                for left in 0..=full.len() {
                    for pending in [false, true] {
                        let tag = format!("{suite:?} rotation={rotation} {left} {pending}");
                        let mut tx = ch(suite, Client);
                        let mut sink = StopsAfter {
                            left,
                            pending,
                            written: Vec::new(),
                        };
                        let send = async {
                            if rotation {
                                let r = tx.send_key_rotate(&mut sink, &SALT).await;
                                r.map_err(|e| e.downcast::<std::io::Error>().unwrap().kind())
                            } else {
                                match tx.write_frame(&mut sink, b"unfinished").await {
                                    Err(FrameError::Io(e)) => Err(e.kind()),
                                    r => panic!("{tag}: {r:?}"),
                                }
                            }
                        };
                        if pending {
                            // Polled once, then dropped.
                            let r = tokio::time::timeout(Duration::ZERO, send).await;
                            assert!(r.is_err(), "{tag}: {r:?}");
                        } else {
                            assert_eq!(within(send).await, Err(ErrorKind::BrokenPipe), "{tag}");
                        }
                        assert_eq!(sink.written, full[..left], "{tag}");

                        let mut twin = ch(suite, Client);
                        seal(&mut twin, b"one record");
                        assert_eq!(seal(&mut tx, b"next"), seal(&mut twin, b"next"), "{tag}");
                    }
                }
            }
        }
    }

    /// One end of a pair, driven by the async or by the synchronous functions.
    struct End {
        ch: EncryptedChannel,
        is_async: bool,
    }

    impl End {
        /// `Err` is the salt of a rotation, `Ok` the payload of a DATA record.
        async fn send(&mut self, op: &Result<Vec<u8>, [u8; 32]>) -> Vec<u8> {
            let mut wire = Vec::new();
            match (op, self.is_async) {
                (Ok(d), true) => self.ch.write_frame(&mut wire, d).await.unwrap(),
                (Ok(d), false) => self.ch.seal_frame(d, &mut wire).unwrap(),
                (Err(s), true) => self.ch.send_key_rotate(&mut wire, s).await.unwrap(),
                (Err(s), false) => self.ch.seal_key_rotate(s, &mut wire).unwrap(),
            }
            wire
        }

        async fn receive(&mut self, mut wire: &[u8]) -> Result<Vec<u8>, [u8; 32]> {
            let got = if self.is_async {
                let got = self.ch.read_frame(&mut wire).await;
                assert!(wire.is_empty());
                got
            } else {
                self.ch.open_frame(wire)
            };
            match got.unwrap() {
                FrameResult::Data(d) => Ok(d),
                FrameResult::KeyRotate(s) => Err(s),
                FrameResult::End => panic!("unexpected END"),
            }
        }
    }

    /// Fixed-seed generator (SplitMix64), so a failure repeats.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    #[tokio::test]
    async fn random_scripts_agree_on_every_pairing_and_never_repeat_a_nonce() {
        for suite in SuiteId::ALL {
            // (client is async, server is async)
            let mut pairs = [(true, true), (false, false), (true, false), (false, true)].map(
                |(client, server)| {
                    [(Client, client), (Server, server)].map(|(role, is_async)| End {
                        ch: ch(suite, role),
                        is_async,
                    })
                },
            );
            let mut rng = Rng(u64::from(suite.wire_id()));
            let mut nonces = [HashSet::new(), HashSet::new()];
            let mut rotations = [0, 0];
            for i in 0..2000 {
                let from = (rng.next() % 2) as usize;
                let op = if rng.next() < u64::MAX / 10 {
                    rotations[from] += 1;
                    Err([rng.next() as u8; 32])
                } else {
                    let len = (rng.next() % 200) as usize;
                    Ok((0..len).map(|_| rng.next() as u8).collect())
                };
                let mut first: Option<Vec<u8>> = None;
                for (p, pair) in pairs.iter_mut().enumerate() {
                    let tag = format!("{suite:?} operation {i} pair {p}");
                    let wire = within(pair[from].send(&op)).await;
                    assert_eq!(within(pair[1 - from].receive(&wire)).await, op, "{tag}");
                    assert_eq!(*first.get_or_insert_with(|| wire.clone()), wire, "{tag}");
                }
                let wire = first.unwrap();
                let nonce = if op.is_ok() {
                    &wire[13..25]
                } else {
                    &wire[1..13]
                };
                assert!(
                    nonces[from].insert(nonce.to_vec()),
                    "{suite:?} operation {i}: nonce repeated"
                );
            }
            assert!(rotations.iter().all(|&n| n > 50), "{rotations:?}");
        }
    }

    /// The one frame the two readers refuse with different errors: a DATA length
    /// lowered to another valid value. The stream reader takes the shorter record,
    /// whose tag is wrong; the slice reader sees the bytes left over.
    #[tokio::test]
    async fn a_lowered_length_is_refused_by_both_readers_with_their_own_error() {
        for suite in SuiteId::ALL {
            let mut frame = next(suite).data;
            assert_eq!(frame[1..5], 20u32.to_be_bytes());
            frame[4] = 19;

            let mut n = next(suite);
            let e = within(n.rx.read_frame(&mut &frame[..])).await.unwrap_err();
            assert!(matches!(e, FrameError::AeadFailure), "{suite:?}: {e:?}");
            assert_unchanged(suite, n, "read_frame");

            let mut n = next(suite);
            let e = n.rx.open_frame(&frame).unwrap_err();
            assert!(
                matches!(&e, FrameError::Invalid(m) if m == "1 bytes after the frame"),
                "{suite:?}: {e:?}"
            );
            assert_unchanged(suite, n, "open_frame");
        }
    }
}
