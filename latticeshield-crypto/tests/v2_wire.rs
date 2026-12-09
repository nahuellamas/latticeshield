//! Protocol v2 wire messages and transcript hash (L21) through the public `wire` API.
//!
//! `tests/vectors/v2_wire.json` is meant to be shared with the JS SDK. Its frames
//! and hashes were computed with Python 3 `struct`/`hashlib` from the layout in
//! `src/wire.rs`, independently of this crate; see its "method" field.

use latticeshield_crypto::suite::SuiteId;
use latticeshield_crypto::wire::{
    client_auth_hash, server_hello_signed_len, transcript_hash, ClientAuth, ClientHello,
    FrameHeader, MessageType, Offer, ServerHello, WireError, HEADER_LEN, MAX_OFFERED_SUITES,
};

// `tests/vectors/v2_wire.json` is a tracked file of this repository, added in the
// commit before the wire module, with values computed independently (Python
// `struct`/`hashlib`), and shared with the JS SDK. Completeness is asserted below.
const VECTORS: &str = include_str!("vectors/v2_wire.json");
const BOTH: [SuiteId; 2] = SuiteId::ALL;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Same fill as the vectors file: byte i = (31 i + tag) mod 256.
fn fill(tag: usize, n: usize) -> Vec<u8> {
    (0..n).map(|i| ((31 * i + tag) % 256) as u8).collect()
}

fn nonce(tag: usize) -> [u8; 32] {
    fill(tag, 32).try_into().unwrap()
}

fn known(suite: SuiteId) -> Offer {
    let p = suite.params();
    Offer::Known {
        suite,
        ecdh_public: fill(2, p.ecdh_public_key_len),
        kem_encapsulation_key: fill(3, p.kem_encapsulation_key_len),
    }
}

fn m1(offers: Vec<Offer>) -> ClientHello {
    ClientHello {
        client_nonce: nonce(1),
        offers,
    }
}

fn m2(suite: SuiteId) -> ServerHello {
    let p = suite.params();
    ServerHello {
        suite,
        server_nonce: nonce(4),
        ecdh_public: fill(5, p.ecdh_public_key_len),
        kem_ciphertext: fill(6, p.kem_ciphertext_len),
        client_auth_required: true,
        signature: fill(7, p.signature_len),
        confirmation_mac: fill(8, p.hash_output_len),
    }
}

fn m3(suite: SuiteId) -> ClientAuth {
    ClientAuth {
        suite,
        signature: fill(9, suite.params().signature_len),
    }
}

fn get(obj: &str, name: &str) -> Vec<u8> {
    let needle = format!("\"{name}\": \"");
    let start = obj.find(&needle).unwrap() + needle.len();
    hex(&obj[start..start + obj[start..].find('"').unwrap()])
}

/// Replaces the length field of a frame.
fn with_len(frame: &[u8], len: u32) -> Vec<u8> {
    let mut f = frame.to_vec();
    f[1..5].copy_from_slice(&len.to_be_bytes());
    f
}

#[test]
fn json_vectors_match_encoder_decoder_and_transcript() {
    let objs: Vec<&str> = VECTORS.split("\"suite_id\": \"").skip(1).collect();
    assert!(!VECTORS.is_empty());
    assert_eq!(objs.len(), 2);
    for (obj, suite) in objs.into_iter().zip(BOTH) {
        assert_eq!(hex(&obj[..4]), suite.to_wire_bytes());
        for field in ["m1", "m2", "m3", "transcript_hash", "client_auth_hash"] {
            assert!(!get(obj, field).is_empty(), "{field} empty for {suite:?}");
        }
        let (e1, e2, e3) = (get(obj, "m1"), get(obj, "m2"), get(obj, "m3"));
        assert_eq!(m1(vec![known(suite)]).encode().unwrap(), e1);
        assert_eq!(m2(suite).encode().unwrap(), e2);
        assert_eq!(m3(suite).encode().unwrap(), e3);
        assert_eq!(ClientHello::decode(&e1).unwrap(), m1(vec![known(suite)]));
        assert_eq!(ServerHello::decode(&e2).unwrap(), m2(suite));
        assert_eq!(ClientAuth::decode(suite, &e3).unwrap(), m3(suite));
        let signed = &e2[..server_hello_signed_len(suite)];
        assert_eq!(m2(suite).encode_signed_part().unwrap(), signed);
        assert_eq!(
            transcript_hash(&e1, signed).unwrap(),
            get(obj, "transcript_hash")
        );
        assert_eq!(
            client_auth_hash(&e1, &e2).unwrap(),
            get(obj, "client_auth_hash")
        );
    }
}

#[test]
fn pinned_header_layouts() {
    // M1, suite 0x0002 alone: type 1, length 1703, version 2, 1 suite, 0x0002, nonce,
    // share length 97 + 1568 = 0x0681.
    let f = m1(vec![known(SuiteId::P384MlKem1024)]).encode().unwrap();
    assert_eq!(f[..9], [1, 0, 0, 0x06, 0xa7, 2, 1, 0, 2]);
    assert_eq!(f[9..41], nonce(1));
    assert_eq!(f[41..43], [0x06, 0x81]);
    assert_eq!(f.len(), HEADER_LEN + 1703);

    // M1 offering [0x0002, 0x0001]: ids in preference order, then the shares in the same order.
    let f = m1(vec![
        known(SuiteId::P384MlKem1024),
        known(SuiteId::X25519MlKem768),
    ])
    .encode()
    .unwrap();
    assert_eq!(f[..11], [1, 0, 0, 0x0b, 0x6b, 2, 2, 0, 2, 0, 1]);
    assert_eq!(f[43..45], [0x06, 0x81]);
    assert_eq!(f[45 + 1665..45 + 1667], [0x04, 0xc0]);
    assert_eq!(f.len(), HEADER_LEN + 2923);

    // M2: type 2, length, version 2, chosen suite, nonce; flag right after the ciphertext.
    for (suite, len) in [
        (SuiteId::X25519MlKem768, [0, 0, 0x11, 0x91]),
        (SuiteId::P384MlKem1024, [0, 0, 0x18, 0xe8]),
    ] {
        let f = m2(suite).encode().unwrap();
        assert_eq!(f[0], 2);
        assert_eq!(f[1..5], len);
        assert_eq!(f[5], 2);
        assert_eq!(f[6..8], suite.to_wire_bytes());
        assert_eq!(f[8..40], nonce(4));
        assert_eq!(f[server_hello_signed_len(suite) - 1], 1);
    }
    assert_eq!(server_hello_signed_len(SuiteId::X25519MlKem768), 1161);
    assert_eq!(server_hello_signed_len(SuiteId::P384MlKem1024), 1706);
    let f = m3(SuiteId::X25519MlKem768).encode().unwrap();
    assert_eq!(f[..5], [3, 0, 0, 0x0c, 0xed]);
}

#[test]
fn round_trips_with_unknown_offer_and_flag_false() {
    let offers = vec![
        Offer::Unknown {
            id: 0x7777,
            key_share: vec![1, 2, 3],
        },
        known(SuiteId::X25519MlKem768),
        Offer::Unknown {
            id: 0x0003,
            key_share: vec![],
        },
        known(SuiteId::P384MlKem1024),
    ];
    let hello = m1(offers);
    let f = hello.encode().unwrap();
    let back = ClientHello::decode(&f).unwrap();
    assert_eq!(back, hello);
    assert_eq!(back.encode().unwrap(), f);
    assert_eq!(
        back.offered_suites().collect::<Vec<_>>(),
        [SuiteId::X25519MlKem768, SuiteId::P384MlKem1024]
    );
    let p = SuiteId::P384MlKem1024.params();
    assert_eq!(
        back.key_share(SuiteId::P384MlKem1024),
        Some((
            &fill(2, p.ecdh_public_key_len)[..],
            &fill(3, p.kem_encapsulation_key_len)[..]
        ))
    );

    // An offer of unknown suites only is structurally valid; negotiation decides.
    let only_unknown = m1(vec![Offer::Unknown {
        id: 9,
        key_share: vec![0; 5],
    }]);
    let f = only_unknown.encode().unwrap();
    let back = ClientHello::decode(&f).unwrap();
    assert_eq!(back, only_unknown);
    assert_eq!(back.offered_suites().count(), 0);
    assert_eq!(back.key_share(SuiteId::P384MlKem1024), None);

    for suite in BOTH {
        let mut hello = m2(suite);
        hello.client_auth_required = false;
        let f = hello.encode().unwrap();
        assert_eq!(f[server_hello_signed_len(suite) - 1], 0);
        assert_eq!(ServerHello::decode(&f).unwrap(), hello);
        // Header-then-body path of an async reader.
        let header = FrameHeader::decode(f[..HEADER_LEN].try_into().unwrap()).unwrap();
        assert_eq!(header.msg_type, MessageType::ServerHello);
        assert_eq!(header.body_len, f.len() - HEADER_LEN);
        assert_eq!(ServerHello::decode_body(&f[HEADER_LEN..]).unwrap(), hello);
        let a = m3(suite).encode().unwrap();
        assert_eq!(
            ClientAuth::decode_body(suite, &a[HEADER_LEN..]).unwrap(),
            m3(suite)
        );
    }
}

#[test]
fn header_rejects_unknown_type_and_oversized_length_before_the_body() {
    for t in [0u8, 4, 0xff] {
        assert_eq!(
            FrameHeader::decode([t, 0, 0, 0, 1]),
            Err(WireError::UnknownMessageType(t))
        );
    }
    for msg_type in [
        MessageType::ClientHello,
        MessageType::ServerHello,
        MessageType::ClientAuth,
    ] {
        let max = msg_type.max_body_len();
        let mut h = [msg_type.wire_id(), 0, 0, 0, 0];
        h[1..].copy_from_slice(&(max as u32).to_be_bytes());
        assert_eq!(
            FrameHeader::decode(h),
            Ok(FrameHeader {
                msg_type,
                body_len: max
            })
        );
        h[1..].copy_from_slice(&(max as u32 + 1).to_be_bytes());
        let err = WireError::BodyTooLong {
            msg_type,
            len: max + 1,
            max,
        };
        assert_eq!(FrameHeader::decode(h), Err(err));
        // A complete-buffer decoder given only the header fails on the limit, not on truncation.
        match msg_type {
            MessageType::ClientHello => assert_eq!(ClientHello::decode(&h), Err(err)),
            MessageType::ServerHello => assert_eq!(ServerHello::decode(&h), Err(err)),
            MessageType::ClientAuth => {
                assert_eq!(ClientAuth::decode(SuiteId::P384MlKem1024, &h), Err(err))
            }
        }
    }
    assert_eq!(MessageType::ServerHello.max_body_len(), 6376);
    assert_eq!(MessageType::ClientAuth.max_body_len(), 4627);
    assert_eq!(
        MessageType::ClientHello.max_body_len(),
        2 + 2 * MAX_OFFERED_SUITES + 32 + MAX_OFFERED_SUITES * (2 + 1665)
    );
    let f = m2(SuiteId::X25519MlKem768).encode().unwrap();
    assert_eq!(
        ClientHello::decode(&f),
        Err(WireError::UnexpectedMessageType {
            expected: MessageType::ClientHello,
            actual: MessageType::ServerHello
        })
    );
}

#[test]
fn every_truncation_and_length_mismatch_is_rejected() {
    for suite in BOTH {
        let frames = [
            m1(vec![known(suite)]).encode().unwrap(),
            m2(suite).encode().unwrap(),
            m3(suite).encode().unwrap(),
        ];
        for (i, f) in frames.iter().enumerate() {
            let full = |b: &[u8]| match i {
                0 => ClientHello::decode(b).map(|_| ()),
                1 => ServerHello::decode(b).map(|_| ()),
                _ => ClientAuth::decode(suite, b).map(|_| ()),
            };
            let body = |b: &[u8]| match i {
                0 => ClientHello::decode_body(b).map(|_| ()),
                1 => ServerHello::decode_body(b).map(|_| ()),
                _ => ClientAuth::decode_body(suite, b).map(|_| ()),
            };
            for n in 0..f.len() {
                assert_eq!(full(&f[..n]), Err(WireError::Truncated), "{i} {n}");
                if n >= HEADER_LEN {
                    // Header rewritten to the shorter length: the body itself is short.
                    let cut = with_len(&f[..n], (n - HEADER_LEN) as u32);
                    assert_eq!(full(&cut), Err(WireError::Truncated), "{i} {n}");
                    assert_eq!(body(&f[HEADER_LEN..n]), Err(WireError::Truncated));
                }
            }
            let body_len = (f.len() - HEADER_LEN) as u32;
            let mut extra = f.clone();
            extra.push(0);
            assert_eq!(full(&extra), Err(WireError::TrailingBytes));
            // One byte more than the largest legal body is refused by the limit;
            // below the limit the message decoder finds the extra byte.
            let msg_type = FrameHeader::decode(f[..HEADER_LEN].try_into().unwrap())
                .unwrap()
                .msg_type;
            let max = msg_type.max_body_len();
            let over = |other: WireError| {
                if body_len as usize + 1 > max {
                    WireError::BodyTooLong {
                        msg_type,
                        len: max + 1,
                        max,
                    }
                } else {
                    other
                }
            };
            let trailing = if i == 2 {
                WireError::TrailingBytes
            } else {
                over(WireError::TrailingBytes)
            };
            assert_eq!(
                full(&with_len(&extra, body_len + 1)),
                Err(over(WireError::TrailingBytes))
            );
            assert_eq!(body(&extra[HEADER_LEN..]), Err(trailing));
            assert_eq!(
                full(&with_len(f, body_len + 1)),
                Err(over(WireError::Truncated))
            );
            assert_eq!(
                full(&with_len(f, body_len - 1)),
                Err(WireError::TrailingBytes)
            );
        }
    }
}

#[test]
fn structural_rejections_have_their_own_errors() {
    let suite = SuiteId::X25519MlKem768;
    let good1 = m1(vec![known(suite)]).encode().unwrap();
    let good2 = m2(suite).encode().unwrap();
    for v in [0u8, 1, 3, 0xff] {
        let mut f = good1.clone();
        f[5] = v;
        assert_eq!(
            ClientHello::decode(&f),
            Err(WireError::UnsupportedVersion(v))
        );
        let mut f = good2.clone();
        f[5] = v;
        assert_eq!(
            ServerHello::decode(&f),
            Err(WireError::UnsupportedVersion(v))
        );
    }
    // Hand-built M1 bodies: version, count, ids, nonce, shares.
    let body = |count: u8, ids: &[u16], shares: &[Vec<u8>]| {
        let mut b = vec![2, count];
        ids.iter().for_each(|id| b.extend(id.to_be_bytes()));
        b.extend(nonce(1));
        for s in shares {
            b.extend((s.len() as u16).to_be_bytes());
            b.extend(s);
        }
        b
    };
    let share1 = fill(2, 1216);
    assert_eq!(
        ClientHello::decode_body(&body(0, &[], &[])),
        Err(WireError::EmptySuiteOffer)
    );
    let n = MAX_OFFERED_SUITES as u8 + 1;
    let ids: Vec<u16> = (10..10 + n as u16).collect();
    assert_eq!(
        ClientHello::decode_body(&body(n, &ids, &vec![vec![]; n as usize])),
        Err(WireError::TooManySuites(n as usize))
    );
    let ids: Vec<u16> = (10..10 + n as u16 - 1).collect();
    assert!(ClientHello::decode_body(&body(n - 1, &ids, &vec![vec![]; n as usize - 1])).is_ok());
    assert_eq!(
        ClientHello::decode_body(&body(2, &[1, 1], &[share1.clone(), share1.clone()])),
        Err(WireError::DuplicateSuite(1))
    );
    assert_eq!(
        ClientHello::decode_body(&body(2, &[9, 9], &[vec![], vec![]])),
        Err(WireError::DuplicateSuite(9))
    );
    assert_eq!(
        ClientHello::decode_body(&body(1, &[1], &[fill(2, 1215)])),
        Err(WireError::KeyShareLength {
            suite,
            expected: 1216,
            actual: 1215
        })
    );
    assert_eq!(
        ClientHello::decode_body(&body(1, &[2], std::slice::from_ref(&share1))),
        Err(WireError::KeyShareLength {
            suite: SuiteId::P384MlKem1024,
            expected: 1665,
            actual: 1216
        })
    );
    // Unknown chosen suite in M2.
    for id in [0u16, 3, 0xffff] {
        let mut f = good2.clone();
        f[6..8].copy_from_slice(&id.to_be_bytes());
        assert_eq!(ServerHello::decode(&f), Err(WireError::UnknownSuite(id)));
    }
    // Flag values other than 0 and 1.
    let at = server_hello_signed_len(suite) - 1;
    for v in [2u8, 0x80, 0xff] {
        let mut f = good2.clone();
        f[at] = v;
        assert_eq!(ServerHello::decode(&f), Err(WireError::InvalidFlag(v)));
    }
}

#[test]
fn encoders_refuse_what_has_no_canonical_encoding() {
    let suite = SuiteId::P384MlKem1024;
    let mut bad = m2(suite);
    bad.signature.pop();
    assert_eq!(bad.encode(), Err(WireError::NotCanonical));
    let mut bad = m2(suite);
    bad.kem_ciphertext.push(0);
    assert_eq!(bad.encode(), Err(WireError::NotCanonical));
    assert_eq!(bad.encode_signed_part(), Err(WireError::NotCanonical));
    let mut bad = m3(suite);
    bad.signature.push(0);
    assert_eq!(bad.encode(), Err(WireError::NotCanonical));
    for offers in [
        vec![],
        vec![known(suite), known(suite)],
        vec![Offer::Unknown {
            id: suite.wire_id(),
            key_share: vec![0; 1665],
        }],
        vec![Offer::Unknown {
            id: 7,
            key_share: vec![0; 70_000],
        }],
        (0..MAX_OFFERED_SUITES as u16 + 1)
            .map(|id| Offer::Unknown {
                id: 100 + id,
                key_share: vec![],
            })
            .collect(),
    ] {
        assert_eq!(m1(offers).encode(), Err(WireError::NotCanonical));
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Every decoder on `input`; whatever is accepted must re-encode to itself.
fn check_canonical(input: &[u8]) -> usize {
    let mut accepted = 0;
    if let Ok(h) = ClientHello::decode(input) {
        assert_eq!(h.encode().unwrap(), input);
        accepted += 1;
    }
    if let Ok(h) = ServerHello::decode(input) {
        assert_eq!(h.encode().unwrap(), input);
        let _ = transcript_hash(input, &input[..server_hello_signed_len(h.suite)]).unwrap();
        assert!(client_auth_hash(input, input).is_ok());
        accepted += 1;
    }
    for suite in BOTH {
        if let Ok(a) = ClientAuth::decode(suite, input) {
            assert_eq!(a.encode().unwrap(), input);
            accepted += 1;
        }
    }
    if input.len() > HEADER_LEN {
        let body = &input[HEADER_LEN..];
        let _ = ClientHello::decode_body(body);
        let _ = ServerHello::decode_body(body);
        let _ = ClientAuth::decode_body(SuiteId::X25519MlKem768, body);
        let _ = FrameHeader::decode(input[..HEADER_LEN].try_into().unwrap());
    }
    let _ = transcript_hash(input, input);
    let _ = client_auth_hash(input, input);
    accepted
}

#[test]
fn no_panic_on_random_and_mutated_input_and_accepted_input_is_canonical() {
    // Fixed-seed xorshift64: random byte strings with a plausible header, then
    // byte flips, insertions, deletions and length rewrites of valid frames.
    let mut rng = Rng(0x5eed_1a77_1ce5_0002);
    for _ in 0..3000 {
        let len = rng.below(64);
        let mut b: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        if len > HEADER_LEN && rng.below(2) == 0 {
            b[0] = 1 + rng.below(3) as u8;
            let body = (len - HEADER_LEN) as u32;
            b[1..5].copy_from_slice(&body.to_be_bytes());
            b[5] = 2;
        }
        check_canonical(&b);
    }
    let mut valid = Vec::new();
    for suite in BOTH {
        valid.push(m1(vec![known(suite)]).encode().unwrap());
        valid.push(m2(suite).encode().unwrap());
        valid.push(m3(suite).encode().unwrap());
    }
    valid.push(
        m1(vec![
            Offer::Unknown {
                id: 5,
                key_share: vec![7; 4],
            },
            known(SuiteId::X25519MlKem768),
        ])
        .encode()
        .unwrap(),
    );
    let mut accepted = 0;
    for f in &valid {
        assert_eq!(check_canonical(f), 1);
    }
    for i in 0..3000 {
        let mut f = valid[i % valid.len()].clone();
        for _ in 0..1 + rng.below(3) {
            let at = rng.below(f.len());
            match rng.below(4) {
                0 => f[at] ^= 1 << rng.below(8),
                1 => f.insert(at, rng.next() as u8),
                2 => {
                    f.remove(at);
                }
                _ => {
                    let n = (f.len() - HEADER_LEN.min(f.len())) as u32;
                    let len = n.wrapping_add(rng.below(5) as u32).wrapping_sub(2);
                    if f.len() >= HEADER_LEN {
                        f[1..5].copy_from_slice(&len.to_be_bytes());
                    }
                }
            }
        }
        accepted += check_canonical(&f);
    }
    // Mutations inside fixed fields stay valid, so the canonical check ran.
    assert!(accepted > 100, "{accepted}");
}

#[test]
fn transcript_binds_every_signed_byte_and_nothing_else() {
    for suite in BOTH {
        let e1 = m1(vec![known(suite)]).encode().unwrap();
        let e2 = m2(suite).encode().unwrap();
        let n = server_hello_signed_len(suite);
        let th = transcript_hash(&e1, &e2[..n]).unwrap();
        assert_eq!(th.len(), suite.params().hash_output_len);
        for i in 0..e1.len() {
            let mut x = e1.clone();
            x[i] ^= 0x01;
            assert_ne!(transcript_hash(&x, &e2[..n]).unwrap(), th, "m1 byte {i}");
        }
        for i in 0..n {
            let mut x = e2[..n].to_vec();
            x[i] ^= 0x01;
            // Flipping the suite id gives an unknown suite or the wrong length.
            assert_ne!(transcript_hash(&e1, &x), Ok(th.clone()), "m2 byte {i}");
        }
        // Signature and MAC are outside th, but inside the client-auth hash.
        let ca = client_auth_hash(&e1, &e2).unwrap();
        for i in [n, e2.len() - 1] {
            let mut x = e2.clone();
            x[i] ^= 0x80;
            assert_eq!(transcript_hash(&e1, &x[..n]).unwrap(), th);
            assert_ne!(client_auth_hash(&e1, &x).unwrap(), ca);
        }
        let mut other = m2(suite);
        other.signature = fill(77, other.signature.len());
        other.confirmation_mac = fill(78, other.confirmation_mac.len());
        assert_eq!(other.encode_signed_part().unwrap(), e2[..n]);
        // Inputs of the wrong shape are refused, not hashed.
        assert_eq!(
            transcript_hash(&e1, &e2),
            Err(WireError::TranscriptLength {
                expected: n,
                actual: e2.len()
            })
        );
        assert_eq!(
            client_auth_hash(&e1, &e2[..n]),
            Err(WireError::TranscriptLength {
                expected: e2.len(),
                actual: n
            })
        );
        assert_eq!(transcript_hash(&e1, &e2[..7]), Err(WireError::Truncated));
    }
    // Same signed layout under the two suites gives different hashes.
    let a = m1(vec![known(SuiteId::X25519MlKem768)]).encode().unwrap();
    let b2 = m2(SuiteId::X25519MlKem768).encode().unwrap();
    let c2 = m2(SuiteId::P384MlKem1024).encode().unwrap();
    assert_ne!(
        transcript_hash(&a, &b2[..1161]).unwrap(),
        transcript_hash(&a, &c2[..1706]).unwrap()
    );
}
