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
    for t in [0x00u8, 0x03, 0x04, 0xff] {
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

#[cfg(feature = "transport")]
mod against_async {
    use super::*;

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
}
