//! END record (T4.3g1): the authenticated, last record of one direction. Shared
//! vectors, refusals, the finished state of each direction, and (feature `transport`)
//! equality of the async and the synchronous functions.
//!
//! `tests/vectors/v2_record_end.json` comes from `tests/vectors/gen_v2_record_end.py`,
//! independent of this crate.
use latticeshield_crypto::channel::{complete_frame_len, END_FRAME_LEN};
use latticeshield_crypto::schedule::{CombinerInput, KeySchedule};
use latticeshield_crypto::suite::SuiteId;
use latticeshield_crypto::ChannelRole::{self, Client, Server};
use latticeshield_crypto::{EncryptedChannel, FrameError, FrameResult};

const MAX: usize = 64 * 1024;
const END_LEN: usize = 29;
const _: () = assert!(END_FRAME_LEN == END_LEN);
const SALT: [u8; 32] = [0xA1; 32];
const SCHEDULE: &str = include_str!("vectors/v2_key_schedule.json");
const RECORDS: &str = include_str!("vectors/v2_record_end.json");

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

fn end(c: &mut EncryptedChannel) -> Vec<u8> {
    let mut out = Vec::new();
    c.seal_end(&mut out).unwrap();
    out
}

fn open_end(c: &mut EncryptedChannel, frame: &[u8]) {
    match c.open_frame(frame) {
        Ok(FrameResult::End) => {}
        o => panic!("expected End, got {o:?}"),
    }
}

/// `(send_finished, recv_finished)`.
fn finished(c: &EncryptedChannel) -> (bool, bool) {
    (c.send_finished(), c.recv_finished())
}

fn debug(e: FrameError) -> String {
    format!("{e:?}")
}

fn eof() -> String {
    let e = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "early eof");
    debug(e.into())
}

fn invalid(m: String) -> String {
    debug(FrameError::Invalid(m))
}

/// The records of `suite` in the vectors: `(sent by the client, kind, plaintext, record)`.
fn vectors(suite: SuiteId) -> Vec<(bool, &'static str, Vec<u8>, Vec<u8>)> {
    let records: Vec<_> = suite_obj(RECORDS, suite)
        .split("\"dir\": ")
        .skip(1)
        .map(|r| {
            let (pt, rec) = (unhex(get(r, "plaintext")), unhex(get(r, "record")));
            (r.starts_with("\"c2s\""), get(r, "kind"), pt, rec)
        })
        .collect();
    let kinds: Vec<_> = records.iter().map(|r| (r.0, r.1)).collect();
    // An END after some DATA, and one after a rotation of its direction.
    assert_eq!(kinds[..4].last(), Some(&(true, "end")));
    assert_eq!(
        kinds[5..],
        [(false, "key_rotate"), (false, "data"), (false, "end")]
    );
    records
}

#[test]
fn shared_vectors_are_reproduced_by_the_synchronous_api() {
    for suite in SuiteId::ALL {
        let (mut c, mut s) = (ch(suite, Client), ch(suite, Server));
        for (from_client, kind, pt, rec) in vectors(suite) {
            let (tx, rx) = if from_client {
                (&mut c, &mut s)
            } else {
                (&mut s, &mut c)
            };
            // Appended to what the buffer already holds.
            let mut out = b"queued".to_vec();
            match kind {
                "end" => {
                    assert_eq!((tx.send_finished(), rx.recv_finished()), (false, false));
                    tx.seal_end(&mut out).unwrap();
                    assert_eq!(rec.len(), END_LEN);
                    open_end(rx, &rec);
                    assert_eq!((tx.send_finished(), rx.recv_finished()), (true, true));
                }
                "key_rotate" => {
                    let salt: [u8; 32] = pt.try_into().unwrap();
                    tx.seal_key_rotate(&salt, &mut out).unwrap();
                    assert_eq!(open_rotate(rx, &rec), salt);
                }
                _ => {
                    tx.seal_frame(&pt, &mut out).unwrap();
                    assert_eq!(open_data(rx, &rec), pt);
                }
            }
            assert_eq!(out, [b"queued", &rec[..]].concat(), "{suite:?} {kind}");
        }
        assert_eq!((finished(&c), finished(&s)), ((true, true), (true, true)));
    }
}

#[test]
fn complete_frame_len_knows_the_end_record() {
    for suite in SuiteId::ALL {
        let frame = end(&mut ch(suite, Client));
        assert_eq!((frame.len(), frame[0]), (END_LEN, 0x03));
        for cut in 0..frame.len() {
            assert_eq!(complete_frame_len(&frame[..cut], MAX).unwrap(), None);
        }
        assert_eq!(complete_frame_len(&frame, MAX).unwrap(), Some(END_LEN));
        let more = [&frame[..], &[0xff; 40]].concat();
        assert_eq!(complete_frame_len(&more, MAX).unwrap(), Some(END_LEN));
    }
}

/// 0x05 and 0x99 are unassigned types, whatever follows them.
#[test]
fn unassigned_types_are_still_refused() {
    for suite in SuiteId::ALL {
        for t in [0x05u8, 0x99] {
            let want = invalid(format!("unknown frame type: {t:#04x}"));
            let mut frame = end(&mut ch(suite, Client));
            frame[0] = t;
            for bytes in [&frame[..1], &frame] {
                assert_eq!(debug(complete_frame_len(bytes, MAX).unwrap_err()), want);
                let mut rx = ch(suite, Server);
                assert_eq!(debug(rx.open_frame(bytes).unwrap_err()), want);
                assert_eq!(finished(&rx), (false, false));
            }
        }
    }
}

/// A server that accepted one record (seq 0), and an END with the next seq.
fn receiver(suite: SuiteId) -> (EncryptedChannel, Vec<u8>) {
    let (mut tx, mut rx) = (ch(suite, Client), ch(suite, Server));
    assert_eq!(open_data(&mut rx, &seal(&mut tx, b"first")), b"first");
    (rx, end(&mut tx))
}

/// Neither direction of `rx` moved since [`receiver`]: it still opens the peer's next
/// records up to an END, and seals what a channel that saw nothing seals.
fn assert_unchanged(suite: SuiteId, mut rx: EncryptedChannel, tag: &str) {
    assert_eq!(finished(&rx), (false, false), "{tag}");
    assert!(!rx.send_epoch_behind(), "{tag}");
    let mut tx = ch(suite, Client);
    seal(&mut tx, b"first");
    assert_eq!(
        open_data(&mut rx, &seal(&mut tx, b"next")),
        b"next",
        "{tag}"
    );
    assert_eq!(open_rotate(&mut rx, &rotate(&mut tx, &SALT)), SALT, "{tag}");
    open_end(&mut rx, &end(&mut tx));
    let mut control = ch(suite, Server);
    assert_eq!(
        seal(&mut rx, b"reply"),
        seal(&mut control, b"reply"),
        "{tag}"
    );
}

/// `frame` under another type byte, laid out as a record of that type.
fn retagged(suite: SuiteId) -> Vec<(&'static str, Vec<u8>)> {
    let at_seq_1 = |f: fn(&mut EncryptedChannel) -> Vec<u8>| {
        let mut tx = ch(suite, Client);
        seal(&mut tx, b"first");
        f(&mut tx)
    };
    let end = at_seq_1(end);
    let data = at_seq_1(|c| seal(c, b""));
    let rotation = at_seq_1(|c| rotate(c, &SALT));
    let (nonce, tag) = end[1..].split_at(12);
    // All three carry the same seq and nonce: only the additional data differs.
    assert_eq!((nonce, nonce), (&data[13..25], &rotation[1..13]));
    vec![
        (
            "END as DATA",
            [&[1, 0, 0, 0, 16][..], &nonce[..8], nonce, tag].concat(),
        ),
        (
            "END as KEY_ROTATE",
            [&[2][..], nonce, &[0; 32], tag].concat(),
        ),
        ("DATA as END", [&[3][..], &data[13..]].concat()),
        (
            "KEY_ROTATE as END",
            [&[3][..], nonce, &rotation[45..]].concat(),
        ),
    ]
}

/// A frame and the Debug form of the error it gives.
type Refused = (Vec<u8>, String);

/// Groups of frames refused without any effect by
/// [`receiver`]. A group is a changed byte (with its 255 other values), the
/// truncations, or a retagged record.
fn refused(suite: SuiteId) -> Vec<(String, Vec<Refused>)> {
    let good = receiver(suite).1;
    let aead = || debug(FrameError::AeadFailure);
    let mut out = Vec::new();
    for at in 0..good.len() {
        let changes = (1..=255u8).map(|x| {
            let mut frame = good.clone();
            frame[at] ^= x;
            let want = match (at, frame[at]) {
                // The seq bytes are read as the length.
                (0, 0x01) => invalid("frame len invalido: 0".into()),
                // Shorter than a KEY_ROTATE.
                (0, 0x02) => eof(),
                (0, t) => invalid(format!("unknown frame type: {t:#04x}")),
                (8, 0) => debug(FrameError::Replay {
                    received: 0,
                    last_seen: 0,
                }),
                (9..=12, _) => invalid("nonce mismatch for seq 1 at epoch 0".into()),
                _ => aead(),
            };
            (frame, want)
        });
        out.push((format!("byte {at}"), changes.collect()));
    }
    let cuts = (0..good.len()).map(|n| (good[..n].to_vec(), eof()));
    out.push(("truncated".into(), cuts.collect()));
    for (name, frame) in retagged(suite) {
        out.push((name.into(), vec![(frame, aead())]));
    }
    out
}

#[test]
fn changed_truncated_and_retagged_end_records_are_refused_without_changing_state() {
    for suite in SuiteId::ALL {
        for (name, cases) in refused(suite) {
            let mut rx = receiver(suite).0;
            for (frame, want) in cases {
                let tag = format!("{suite:?} {name} {frame:02x?}");
                let e = rx.open_frame(&frame).expect_err(&tag);
                assert_eq!(debug(e), want, "{tag}");
            }
            assert_unchanged(suite, rx, &format!("{suite:?} {name}"));
        }
        let (mut rx, frame) = receiver(suite);
        let e = rx.open_frame(&[&frame[..], &[1]].concat()).unwrap_err();
        assert_eq!(debug(e), invalid("1 bytes after the frame".into()));
        assert_unchanged(suite, rx, "trailing byte");
        // Control: the untouched record.
        let (mut rx, frame) = receiver(suite);
        open_end(&mut rx, &frame);
        assert_eq!(finished(&rx), (false, true));
    }
}

/// An END whose predecessor was dropped is a gap, sticky as for the other records, and
/// does not finish the direction.
#[test]
fn end_after_a_dropped_record_is_a_sticky_gap() {
    for suite in SuiteId::ALL {
        let mut tx = ch(suite, Client);
        let mut rx = ch(suite, Server);
        open_data(&mut rx, &seal(&mut tx, b"first"));
        let dropped = seal(&mut tx, b"dropped");
        let frame = end(&mut tx);
        for f in [&frame, &dropped, &frame] {
            assert!(matches!(
                rx.open_frame(f),
                Err(FrameError::SequenceGap {
                    expected: 1,
                    received: 2
                })
            ));
            assert_eq!(finished(&rx), (false, false), "{suite:?}");
        }
        // The other direction is untouched.
        assert_eq!(open_data(&mut tx, &seal(&mut rx, b"reply")), b"reply");
    }
}

/// What must be refused after [`receiver`]'s END (seq 1), whatever it is: the END again,
/// correctly sealed records with the same and the next seq (made by a sender that never
/// ended), and bytes that are no record.
fn after_end(suite: SuiteId) -> Vec<(String, Vec<u8>)> {
    let mut out = vec![
        ("replayed END".to_string(), receiver(suite).1),
        ("nothing".into(), vec![]),
        ("unknown type".into(), vec![0x05]),
    ];
    for seq in [1, 2] {
        let sender = || {
            let mut tx = ch(suite, Client);
            (0..seq).for_each(|_| drop(seal(&mut tx, b"x")));
            tx
        };
        out.push((format!("DATA {seq}"), seal(&mut sender(), b"late")));
        out.push((format!("KEY_ROTATE {seq}"), rotate(&mut sender(), &SALT)));
        out.push((format!("END {seq}"), end(&mut sender())));
    }
    out
}

/// After refusals in its finished receive direction, `rx` still sends DATA, a rotation
/// and an END, the same bytes as a channel that received nothing.
fn assert_still_sends(suite: SuiteId, mut rx: EncryptedChannel) {
    assert_eq!(finished(&rx), (false, true));
    assert!(!rx.send_epoch_behind(), "a late KEY_ROTATE was applied");
    let (mut control, mut peer) = (ch(suite, Server), ch(suite, Client));
    for round in 0..3u8 {
        let (d, k) = (seal(&mut rx, &[round]), rotate(&mut rx, &[round; 32]));
        assert_eq!(d, seal(&mut control, &[round]), "{suite:?}");
        assert_eq!(k, rotate(&mut control, &[round; 32]), "{suite:?}");
        assert_eq!(open_data(&mut peer, &d), [round]);
        assert_eq!(open_rotate(&mut peer, &k), [round; 32]);
    }
    open_end(&mut peer, &end(&mut rx));
    assert_eq!(finished(&rx), (true, true));
}

#[test]
fn every_frame_after_an_end_is_refused_and_the_other_direction_still_sends() {
    for suite in SuiteId::ALL {
        let (mut rx, frame) = receiver(suite);
        open_end(&mut rx, &frame);
        for (name, frame) in after_end(suite) {
            let e = rx.open_frame(&frame).expect_err(&name);
            assert!(
                matches!(e, FrameError::RecvFinished),
                "{suite:?} {name}: {e:?}"
            );
        }
        assert_still_sends(suite, rx);
    }
}

/// After a local END nothing more is sealed, and the receive direction works on, through
/// rotations, for which no answer is owed.
#[test]
fn after_seal_end_every_send_is_refused_and_the_other_direction_still_receives() {
    for suite in SuiteId::ALL {
        let (mut a, mut b) = (ch(suite, Client), ch(suite, Server));
        // Behind before the END, so the END itself settles the rotation answer.
        open_rotate(&mut a, &rotate(&mut b, &SALT));
        assert!(a.send_epoch_behind());
        open_data(&mut b, &seal(&mut a, b"last"));
        open_end(&mut b, &end(&mut a));
        assert_eq!((finished(&a), finished(&b)), ((true, false), (false, true)));
        assert!(!a.send_epoch_behind());

        let mut out = b"queued".to_vec();
        for round in 0..3u8 {
            for e in [
                a.seal_frame(b"late", &mut out),
                a.seal_frame(b"", &mut out),
                a.seal_frame(&vec![0; MAX + 1], &mut out),
                a.seal_key_rotate(&SALT, &mut out),
                a.seal_end(&mut out),
            ] {
                assert!(matches!(e, Err(FrameError::SendFinished)), "{e:?}");
            }
            assert_eq!(out, b"queued", "{suite:?}");
            assert_eq!(finished(&a), (true, false));

            assert_eq!(open_data(&mut a, &seal(&mut b, &[round; 9])), [round; 9]);
            let salt = [round; 32];
            assert_eq!(open_rotate(&mut a, &rotate(&mut b, &salt)), salt);
            assert!(!a.send_epoch_behind(), "{suite:?}");
            assert_eq!(open_data(&mut a, &seal(&mut b, b"rekeyed")), b"rekeyed");
        }
        open_end(&mut a, &end(&mut b));
        assert_eq!((finished(&a), finished(&b)), ((true, true), (true, true)));
    }
}

/// An END of the receiver's own direction, of an epoch it has not reached or under the
/// key of the epoch it left: refused, nothing is finished, and the genuine records of
/// both directions still open.
#[test]
fn end_records_of_another_direction_or_epoch_are_refused_without_changing_state() {
    let mismatch =
        |seq: u64, epoch: u32| invalid(format!("nonce mismatch for seq {seq} at epoch {epoch}"));
    for suite in SuiteId::ALL {
        for role in [Client, Server] {
            let other = if role == Client { Server } else { Client };
            // Reflected: `rx`'s own direction, with the seq and epoch it expects.
            let (mut tx, mut rx) = (ch(suite, other), ch(suite, role));
            let reflected = end(&mut ch(suite, role));
            let genuine = end(&mut ch(suite, other));
            assert_eq!(reflected[..13], genuine[..13], "same type and nonce");
            let e = rx.open_frame(&reflected).unwrap_err();
            assert_eq!(debug(e), debug(FrameError::AeadFailure));
            assert_eq!(finished(&rx), (false, false));

            // Next epoch, before `rx` saw the rotation.
            let mut ahead = ch(suite, other);
            rotate(&mut ahead, &SALT);
            let e = rx.open_frame(&end(&mut ahead)).unwrap_err();
            assert_eq!(debug(e), mismatch(0, 0));
            assert_eq!(finished(&rx), (false, false));

            // Previous epoch, after the rotation: as sent, and with the new epoch
            // written into its nonce.
            let mut old = end(&mut ch(suite, other));
            assert_eq!(open_rotate(&mut rx, &rotate(&mut tx, &SALT)), SALT);
            let e = rx.open_frame(&old).unwrap_err();
            assert_eq!(debug(e), mismatch(0, 1));
            old[9..13].copy_from_slice(&1u32.to_be_bytes());
            let e = rx.open_frame(&old).unwrap_err();
            assert_eq!(debug(e), debug(FrameError::AeadFailure));
            assert_eq!(finished(&rx), (false, false));

            assert_eq!(open_data(&mut rx, &seal(&mut tx, b"next")), b"next");
            assert_eq!(open_data(&mut tx, &seal(&mut rx, b"reply")), b"reply");
            open_end(&mut rx, &end(&mut tx));
            open_end(&mut tx, &end(&mut rx));
            assert_eq!((finished(&rx), finished(&tx)), ((true, true), (true, true)));
        }
    }
}

/// What a caller that gives END no meaning reports.
#[test]
fn unexpected_end_is_an_invalid_frame() {
    let e = FrameError::unexpected_end();
    assert_eq!(e.to_string(), "invalid frame: unexpected END record");
}

#[cfg(feature = "transport")]
mod against_async {
    use super::*;
    use std::future::Future;
    use std::io::ErrorKind;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    /// Fails instead of hanging when a future never completes.
    async fn within<F: Future>(f: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(60), f)
            .await
            .expect("timed out")
    }

    #[derive(Debug, Clone, PartialEq)]
    enum Op {
        Data(Vec<u8>),
        Rotate([u8; 32]),
        End,
    }

    async fn send(c: &mut EncryptedChannel, is_async: bool, op: &Op) -> Vec<u8> {
        let mut out = Vec::new();
        match (op, is_async) {
            (Op::Data(d), true) => within(c.write_frame(&mut out, d)).await.unwrap(),
            (Op::Data(d), false) => c.seal_frame(d, &mut out).unwrap(),
            (Op::Rotate(s), true) => within(c.send_key_rotate(&mut out, s)).await.unwrap(),
            (Op::Rotate(s), false) => c.seal_key_rotate(s, &mut out).unwrap(),
            (Op::End, true) => within(c.send_end(&mut out)).await.unwrap(),
            (Op::End, false) => c.seal_end(&mut out).unwrap(),
        }
        out
    }

    async fn receive(c: &mut EncryptedChannel, is_async: bool, mut wire: &[u8]) -> Op {
        let got = if is_async {
            let got = within(c.read_frame(&mut wire)).await;
            assert!(wire.is_empty());
            got
        } else {
            c.open_frame(wire)
        };
        match got.unwrap() {
            FrameResult::Data(d) => Op::Data(d),
            FrameResult::KeyRotate(s) => Op::Rotate(s),
            FrameResult::End => Op::End,
        }
    }

    #[tokio::test]
    async fn shared_vectors_are_reproduced_by_the_async_api() {
        for suite in SuiteId::ALL {
            let (mut c, mut s) = (ch(suite, Client), ch(suite, Server));
            for (from_client, kind, pt, rec) in vectors(suite) {
                let (tx, rx) = if from_client {
                    (&mut c, &mut s)
                } else {
                    (&mut s, &mut c)
                };
                let op = match kind {
                    "end" => Op::End,
                    "key_rotate" => Op::Rotate(pt.try_into().unwrap()),
                    _ => Op::Data(pt),
                };
                assert_eq!(send(tx, true, &op).await, rec, "{suite:?} {kind}");
                assert_eq!(receive(rx, true, &rec).await, op, "{suite:?} {kind}");
            }
            assert_eq!((finished(&c), finished(&s)), ((true, true), (true, true)));
        }
    }

    #[tokio::test]
    async fn read_frame_gives_the_same_errors() {
        for suite in SuiteId::ALL {
            for (name, cases) in refused(suite) {
                let mut rx = receiver(suite).0;
                for (frame, want) in cases {
                    let tag = format!("{suite:?} {name} {frame:02x?}");
                    let e = within(rx.read_frame(&mut &frame[..]))
                        .await
                        .expect_err(&tag);
                    assert_eq!(debug(e), want, "{tag}");
                }
                assert_unchanged(suite, rx, &format!("{suite:?} {name}"));
            }
            // A stream may hold more after the END; `read_frame` leaves it there.
            let (mut rx, frame) = receiver(suite);
            let more = [&frame[..], &[1]].concat();
            let mut stream = &more[..];
            let got = within(rx.read_frame(&mut stream)).await;
            assert!(matches!(got, Ok(FrameResult::End)), "{got:?}");
            assert_eq!(stream, [1]);
            for (name, frame) in after_end(suite) {
                let e = within(rx.read_frame(&mut &frame[..]))
                    .await
                    .expect_err(&name);
                assert!(
                    matches!(e, FrameError::RecvFinished),
                    "{suite:?} {name}: {e:?}"
                );
            }
            assert_still_sends(suite, rx);
        }
    }

    /// On an open stream a cut END is waited for, at every byte.
    #[tokio::test]
    async fn read_frame_waits_for_the_rest_of_an_end() {
        for suite in SuiteId::ALL {
            for cut in 0..END_LEN {
                let (mut rx, frame) = receiver(suite);
                let (mut near, mut far) = tokio::io::duplex(64);
                near.write_all(&frame[..cut]).await.unwrap();
                {
                    let read = rx.read_frame(&mut far);
                    tokio::pin!(read);
                    let early = tokio::time::timeout(Duration::from_millis(1), &mut read).await;
                    assert!(early.is_err(), "{suite:?} {cut}: {early:?}");
                    near.write_all(&frame[cut..]).await.unwrap();
                    let got = within(read).await;
                    assert!(matches!(got, Ok(FrameResult::End)), "{got:?}");
                }
                assert_eq!(finished(&rx), (false, true));
            }
        }
    }

    #[tokio::test]
    async fn async_sends_after_an_end_are_refused_and_write_nothing() {
        for suite in SuiteId::ALL {
            let (mut a, mut b) = (ch(suite, Client), ch(suite, Server));
            let frame = send(&mut a, true, &Op::End).await;
            open_end(&mut b, &frame);
            let mut out = Vec::new();
            for e in [
                within(a.write_frame(&mut out, b"late")).await,
                within(a.send_end(&mut out)).await,
                within(a.send_key_rotate(&mut out, &SALT))
                    .await
                    .map_err(|e| e.downcast().unwrap()),
            ] {
                assert!(matches!(e, Err(FrameError::SendFinished)), "{e:?}");
            }
            assert!(out.is_empty(), "{suite:?}");
            assert_eq!(open_data(&mut a, &seal(&mut b, b"reply")), b"reply");
        }
    }

    /// Part of the END may be on the wire, so nothing can follow it.
    #[tokio::test]
    async fn a_failed_send_end_finishes_the_send_direction() {
        for suite in SuiteId::ALL {
            let mut a = ch(suite, Client);
            let (mut near, far) = tokio::io::duplex(64);
            drop(far);
            let e = within(a.send_end(&mut near)).await.unwrap_err();
            assert!(
                matches!(&e, FrameError::Io(io) if io.kind() == ErrorKind::BrokenPipe),
                "{e:?}"
            );
            assert_eq!(finished(&a), (true, false));
            let e = a.seal_frame(b"late", &mut Vec::new()).unwrap_err();
            assert!(matches!(e, FrameError::SendFinished), "{e:?}");
            let reply = seal(&mut ch(suite, Server), b"reply");
            assert_eq!(open_data(&mut a, &reply), b"reply");
        }
    }

    /// A `send_end` dropped after any number of bytes went out: the direction is
    /// finished, nothing more is written, and receiving goes on through a rotation. A
    /// future that was never polled sealed nothing.
    #[tokio::test]
    async fn a_cancelled_send_end_finishes_the_send_direction() {
        for suite in SuiteId::ALL {
            let want = end(&mut ch(suite, Client));
            for sent in 1..END_LEN {
                let tag = format!("{suite:?} {sent}");
                let mut a = ch(suite, Client);
                // The pipe holds `sent` bytes, so the write stops there.
                let (mut near, mut far) = tokio::io::duplex(sent);
                {
                    let send = a.send_end(&mut near);
                    tokio::pin!(send);
                    let poll = std::future::poll_fn(|cx| {
                        std::task::Poll::Ready(send.as_mut().poll(cx).is_pending())
                    });
                    assert!(poll.await, "{tag}: the write must be pending");
                }
                assert_eq!(finished(&a), (true, false), "{tag}");

                let mut out = Vec::new();
                let rotation = within(a.send_key_rotate(&mut out, &SALT)).await;
                let rotation = rotation.unwrap_err();
                assert_eq!(
                    format!("{rotation:#}"),
                    format!("seal KEY_ROTATE frame: {}", FrameError::SendFinished)
                );
                for e in [
                    a.seal_frame(b"late", &mut out),
                    a.seal_key_rotate(&SALT, &mut out),
                    a.seal_end(&mut out),
                    within(a.write_frame(&mut out, b"late")).await,
                    within(a.send_end(&mut out)).await,
                    Err(rotation.downcast().unwrap()),
                ] {
                    assert!(matches!(e, Err(FrameError::SendFinished)), "{tag}: {e:?}");
                }
                assert!(out.is_empty(), "{tag}");

                drop(near);
                let mut wire = Vec::new();
                within(tokio::io::AsyncReadExt::read_to_end(&mut far, &mut wire))
                    .await
                    .unwrap();
                assert_eq!(wire, want[..sent], "{tag}");

                let mut b = ch(suite, Server);
                assert_eq!(open_data(&mut a, &seal(&mut b, b"reply")), b"reply");
                assert_eq!(open_rotate(&mut a, &rotate(&mut b, &SALT)), SALT);
                assert!(!a.send_epoch_behind(), "{tag}");
                assert_eq!(open_data(&mut a, &seal(&mut b, b"rekeyed")), b"rekeyed");
                open_end(&mut a, &end(&mut b));
            }

            let mut a = ch(suite, Client);
            let mut out = Vec::new();
            drop(a.send_end(&mut out));
            assert!(out.is_empty());
            assert_eq!(finished(&a), (false, false), "{suite:?}");
            assert_eq!(end(&mut a), want, "no sequence number was consumed");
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

    /// DATA, rotations and one END per direction; the direction that ends first is the
    /// client's in one script and the server's in the other, and the rest goes on alone.
    #[tokio::test]
    async fn random_scripts_agree_on_every_pairing() {
        const STEPS: usize = 600;
        for suite in SuiteId::ALL {
            for first in [0, 1] {
                let mut rng = Rng(u64::from(suite.wire_id()) * 2 + first as u64);
                // (client is async, server is async)
                let modes = [[true, true], [false, false], [true, false], [false, true]];
                let mut pairs = modes.map(|_| [ch(suite, Client), ch(suite, Server)]);
                let ends_at = [200 + rng.next() as usize % 100, STEPS - 1];
                let mut rotations_after_an_end = 0;
                for i in 0..STEPS {
                    let op = if ends_at.contains(&i) {
                        Op::End
                    } else if rng.next() < u64::MAX / 10 {
                        Op::Rotate([rng.next() as u8; 32])
                    } else {
                        let len = (rng.next() % 200) as usize;
                        Op::Data((0..len).map(|_| rng.next() as u8).collect())
                    };
                    let from = match i {
                        _ if i == ends_at[0] => first,
                        _ if i > ends_at[0] => 1 - first,
                        _ => (rng.next() % 2) as usize,
                    };
                    if i > ends_at[0] && matches!(op, Op::Rotate(_)) {
                        rotations_after_an_end += 1;
                    }
                    let mut reference: Option<Vec<u8>> = None;
                    for (pair, mode) in pairs.iter_mut().zip(modes) {
                        let tag = format!("{suite:?} ends first {first} step {i} {mode:?}");
                        let wire = send(&mut pair[from], mode[from], &op).await;
                        let got = receive(&mut pair[1 - from], mode[1 - from], &wire).await;
                        assert_eq!(got, op, "{tag}");
                        assert_eq!(
                            *reference.get_or_insert_with(|| wire.clone()),
                            wire,
                            "{tag}"
                        );
                        let ended = |side: usize| i >= ends_at[usize::from(side != first)];
                        for side in [0, 1] {
                            assert_eq!(
                                finished(&pair[side]),
                                (ended(side), ended(1 - side)),
                                "{tag}"
                            );
                        }
                    }
                }
                assert!(rotations_after_an_end > 5, "{rotations_after_an_end}");
            }
        }
    }
}
