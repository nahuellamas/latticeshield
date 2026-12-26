//! Protocol v2 wire messages and transcript hash (L21).
//!
//! Only structure is checked here; key shares, ciphertexts and signatures are
//! validated by `kex` and `sig`. Every fixed size comes from the suite registry.
//!
//! # Wire specification
//!
//! Integers are big-endian. Every message is one frame:
//! `type u8 | length u32 | body`, with `length` the body length. Types:
//! `0x01` ClientHello (M1), `0x02` ServerHello (M2), `0x03` ClientAuth (M3),
//! `0x04` Error.
//! A header announcing more than [`MessageType::max_body_len`] is rejected
//! before any body byte is read.
//!
//! - M1 body: `version u8 = 2 | count u8 | suite_id u16 * count | client_nonce 32 |
//!   (share_len u16 | share) * count`. Ids are in client preference order and the
//!   shares follow in the same order. A share of a known suite is
//!   `ecdh_public | kem_encapsulation_key` with exactly the registry lengths; a
//!   share of an unknown suite is kept opaque and skipped by negotiation. The
//!   count is 1 to [`MAX_OFFERED_SUITES`]; an id may appear once.
//! - M2 body: `version u8 = 2 | suite_id u16 | server_nonce 32 | ecdh_public |
//!   kem_ciphertext | client_auth_required u8 (0 or 1) | signature | confirmation_mac`.
//!   The suite must be known; every field has its registry length.
//! - M3 body: AES-256-GCM ciphertext of `key_id 48 | signature`, then the 16-byte
//!   tag; [`client_auth_body_len`] bytes for the suite chosen in M2. Key: the
//!   single-use `client auth` key of the key schedule; nonce: 12 zero bytes; AAD:
//!   the 5-byte M3 frame header || `th`. This layer checks only the length; the
//!   handshake decrypts and splits the plaintext. `key_id` is the SHA-384
//!   fingerprint of the client's verifying-key file (`keyfile::fingerprint`, as
//!   raw bytes); it tells the server which accepted key to verify with.
//! - Error body: `reason u8`, exactly one byte, no free text. Sent instead of the
//!   next message on a fatal handshake error, then the connection closes. It is
//!   not part of any transcript; unknown reason codes decode to
//!   [`ErrorReason::Unknown`].
//!
//! Transcript: `th = H(M1 frame || M2 frame up to, not including, the signature)`
//! over the received bytes, frame headers included, with the suite hash. The
//! server signs `th` and the confirmation MAC is computed over `th`. The client
//! authentication signature covers `H(M1 frame || full M2 frame)`, so it also
//! binds the server signature and MAC. Both hash functions check that their
//! inputs are an M1 frame and an M2 frame (or its signed prefix) before hashing.
//!
//! Every accepted byte string has exactly one encoding: `encode` refuses a value
//! whose bytes would not decode back to the same value.

use sha2::{Digest, Sha256, Sha384};
use thiserror::Error;

use crate::schedule::{CLIENT_AUTH_TAG_LEN, NONCE_LEN};
use crate::suite::{HashAlgorithm, SuiteId, SuiteParams};

pub const PROTOCOL_VERSION: u8 = 2;
pub const HEADER_LEN: usize = 5;
pub const MAX_OFFERED_SUITES: usize = 8;
/// Length of the ClientAuth key id (SHA-384 fingerprint).
pub const KEY_ID_LEN: usize = 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageType {
    ClientHello,
    ServerHello,
    ClientAuth,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum WireError {
    #[error("unknown message type 0x{0:02x}")]
    UnknownMessageType(u8),
    #[error("{msg_type:?} body of {len} bytes exceeds the limit of {max}")]
    BodyTooLong {
        msg_type: MessageType,
        len: usize,
        max: usize,
    },
    #[error("expected {expected:?}, received {actual:?}")]
    UnexpectedMessageType {
        expected: MessageType,
        actual: MessageType,
    },
    #[error("message truncated")]
    Truncated,
    #[error("trailing bytes after the message")]
    TrailingBytes,
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u8),
    #[error("empty suite offer")]
    EmptySuiteOffer,
    #[error("{0} suites offered, at most {MAX_OFFERED_SUITES} allowed")]
    TooManySuites(usize),
    #[error("suite 0x{0:04x} offered twice")]
    DuplicateSuite(u16),
    #[error("unknown suite 0x{0:04x}")]
    UnknownSuite(u16),
    #[error("key share for {suite:?} is {actual} bytes, expected {expected}")]
    KeyShareLength {
        suite: SuiteId,
        expected: usize,
        actual: usize,
    },
    #[error("invalid boolean flag value {0}")]
    InvalidFlag(u8),
    #[error("value has no canonical encoding")]
    NotCanonical,
    #[error("transcript input is {actual} bytes, expected {expected}")]
    TranscriptLength { expected: usize, actual: usize },
    #[error("frame header announces {actual} body bytes, expected {expected}")]
    FrameLength { expected: usize, actual: usize },
}

fn key_share_len(p: &SuiteParams) -> usize {
    p.ecdh_public_key_len + p.kem_encapsulation_key_len
}

fn signed_body_len(p: &SuiteParams) -> usize {
    1 + 2 + NONCE_LEN + p.ecdh_public_key_len + p.kem_ciphertext_len + 1
}

fn server_hello_body_len(p: &SuiteParams) -> usize {
    signed_body_len(p) + p.signature_len + p.hash_output_len
}

fn max_over(f: impl Fn(&SuiteParams) -> usize) -> usize {
    SuiteId::ALL
        .iter()
        .map(|s| f(s.params()))
        .max()
        .unwrap_or(0)
}

fn client_auth_len(p: &SuiteParams) -> usize {
    KEY_ID_LEN + p.signature_len + CLIENT_AUTH_TAG_LEN
}

/// Exact M3 body length (ciphertext and tag) for `suite`.
pub fn client_auth_body_len(suite: SuiteId) -> usize {
    client_auth_len(suite.params())
}

/// The M3 frame header for `suite`, part of the M3 AAD.
pub fn client_auth_header(suite: SuiteId) -> [u8; HEADER_LEN] {
    let len = (client_auth_body_len(suite) as u32).to_be_bytes();
    [
        MessageType::ClientAuth.wire_id(),
        len[0],
        len[1],
        len[2],
        len[3],
    ]
}

/// Length of the M2 frame prefix covered by the transcript hash (header included).
pub fn server_hello_signed_len(suite: SuiteId) -> usize {
    HEADER_LEN + signed_body_len(suite.params())
}

impl MessageType {
    pub const fn wire_id(self) -> u8 {
        match self {
            MessageType::ClientHello => 0x01,
            MessageType::ServerHello => 0x02,
            MessageType::ClientAuth => 0x03,
            MessageType::Error => 0x04,
        }
    }

    pub fn from_wire_id(id: u8) -> Result<Self, WireError> {
        [
            Self::ClientHello,
            Self::ServerHello,
            Self::ClientAuth,
            Self::Error,
        ]
        .into_iter()
        .find(|t| t.wire_id() == id)
        .ok_or(WireError::UnknownMessageType(id))
    }

    /// Largest legal body of this type over every known suite.
    pub fn max_body_len(self) -> usize {
        match self {
            MessageType::ClientHello => {
                2 + MAX_OFFERED_SUITES * (2 + 2 + max_over(key_share_len)) + NONCE_LEN
            }
            MessageType::ServerHello => max_over(server_hello_body_len),
            MessageType::ClientAuth => max_over(client_auth_len),
            MessageType::Error => 1,
        }
    }
}

/// A decoded frame header. An async reader reads [`HEADER_LEN`] bytes, decodes
/// them here, then reads exactly `body_len` bytes and calls `decode_body`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub msg_type: MessageType,
    pub body_len: usize,
}

impl FrameHeader {
    pub fn decode(bytes: [u8; HEADER_LEN]) -> Result<Self, WireError> {
        let msg_type = MessageType::from_wire_id(bytes[0])?;
        let len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
        check_max(msg_type, len)?;
        Ok(Self {
            msg_type,
            body_len: len,
        })
    }
}

fn check_max(msg_type: MessageType, len: usize) -> Result<(), WireError> {
    let max = msg_type.max_body_len();
    if len > max {
        return Err(WireError::BodyTooLong { msg_type, len, max });
    }
    Ok(())
}

/// Checks the header of a complete frame and returns its body.
fn frame_body(frame: &[u8], expected: MessageType) -> Result<&[u8], WireError> {
    let header = frame
        .first_chunk::<HEADER_LEN>()
        .ok_or(WireError::Truncated)?;
    let h = FrameHeader::decode(*header)?;
    if h.msg_type != expected {
        return Err(WireError::UnexpectedMessageType {
            expected,
            actual: h.msg_type,
        });
    }
    let body = &frame[HEADER_LEN..];
    match body.len().cmp(&h.body_len) {
        std::cmp::Ordering::Less => Err(WireError::Truncated),
        std::cmp::Ordering::Greater => Err(WireError::TrailingBytes),
        std::cmp::Ordering::Equal => Ok(body),
    }
}

fn frame(msg_type: MessageType, body: Vec<u8>) -> Result<Vec<u8>, WireError> {
    check_max(msg_type, body.len()).map_err(|_| WireError::NotCanonical)?;
    let mut f = Vec::with_capacity(HEADER_LEN + body.len());
    f.push(msg_type.wire_id());
    f.extend((body.len() as u32).to_be_bytes());
    f.extend(body);
    Ok(f)
}

/// Encoded `frame` if it decodes back to `value`, else `NotCanonical`.
fn canonical<T: PartialEq>(
    value: &T,
    frame: Vec<u8>,
    decode: impl Fn(&[u8]) -> Result<T, WireError>,
) -> Result<Vec<u8>, WireError> {
    match decode(&frame) {
        Ok(back) if back == *value => Ok(frame),
        _ => Err(WireError::NotCanonical),
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if self.0.len() < n {
            return Err(WireError::Truncated);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, WireError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn nonce(&mut self) -> Result<[u8; NONCE_LEN], WireError> {
        let mut n = [0; NONCE_LEN];
        n.copy_from_slice(self.take(NONCE_LEN)?);
        Ok(n)
    }

    fn version(&mut self) -> Result<(), WireError> {
        match self.u8()? {
            PROTOCOL_VERSION => Ok(()),
            v => Err(WireError::UnsupportedVersion(v)),
        }
    }

    fn finish(self) -> Result<(), WireError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(WireError::TrailingBytes)
        }
    }
}

/// One entry of the M1 offer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Offer {
    Known {
        suite: SuiteId,
        ecdh_public: Vec<u8>,
        kem_encapsulation_key: Vec<u8>,
    },
    /// A suite id this build does not know; kept so the message re-encodes exactly.
    Unknown { id: u16, key_share: Vec<u8> },
}

impl Offer {
    fn id(&self) -> u16 {
        match self {
            Offer::Known { suite, .. } => suite.wire_id(),
            Offer::Unknown { id, .. } => *id,
        }
    }
}

/// M1. The protocol version is implicit: always [`PROTOCOL_VERSION`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHello {
    pub client_nonce: [u8; NONCE_LEN],
    /// Client preference order.
    pub offers: Vec<Offer>,
}

impl ClientHello {
    pub fn decode(frame: &[u8]) -> Result<Self, WireError> {
        Self::decode_body(frame_body(frame, MessageType::ClientHello)?)
    }

    pub fn decode_body(body: &[u8]) -> Result<Self, WireError> {
        check_max(MessageType::ClientHello, body.len())?;
        let mut r = Reader(body);
        r.version()?;
        let count = r.u8()? as usize;
        if count == 0 {
            return Err(WireError::EmptySuiteOffer);
        }
        if count > MAX_OFFERED_SUITES {
            return Err(WireError::TooManySuites(count));
        }
        let mut ids = Vec::with_capacity(count);
        for _ in 0..count {
            let id = r.u16()?;
            if ids.contains(&id) {
                return Err(WireError::DuplicateSuite(id));
            }
            ids.push(id);
        }
        let client_nonce = r.nonce()?;
        let mut offers = Vec::with_capacity(count);
        for id in ids {
            let len = r.u16()? as usize;
            let share = r.take(len)?;
            offers.push(match SuiteId::from_wire_id(id) {
                Ok(suite) => {
                    let p = suite.params();
                    if share.len() != key_share_len(p) {
                        return Err(WireError::KeyShareLength {
                            suite,
                            expected: key_share_len(p),
                            actual: share.len(),
                        });
                    }
                    let (ecdh, ek) = share.split_at(p.ecdh_public_key_len);
                    Offer::Known {
                        suite,
                        ecdh_public: ecdh.to_vec(),
                        kem_encapsulation_key: ek.to_vec(),
                    }
                }
                Err(_) => Offer::Unknown {
                    id,
                    key_share: share.to_vec(),
                },
            });
        }
        r.finish()?;
        Ok(Self {
            client_nonce,
            offers,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let count = u8::try_from(self.offers.len()).map_err(|_| WireError::NotCanonical)?;
        let mut b = vec![PROTOCOL_VERSION, count];
        self.offers
            .iter()
            .for_each(|o| b.extend(o.id().to_be_bytes()));
        b.extend(self.client_nonce);
        for o in &self.offers {
            let share = match o {
                Offer::Known {
                    ecdh_public,
                    kem_encapsulation_key,
                    ..
                } => [&ecdh_public[..], &kem_encapsulation_key[..]].concat(),
                Offer::Unknown { key_share, .. } => key_share.clone(),
            };
            let len = u16::try_from(share.len()).map_err(|_| WireError::NotCanonical)?;
            b.extend(len.to_be_bytes());
            b.extend(share);
        }
        canonical(self, frame(MessageType::ClientHello, b)?, Self::decode)
    }

    /// Known offered suites, in client preference order.
    pub fn offered_suites(&self) -> impl Iterator<Item = SuiteId> + '_ {
        self.offers.iter().filter_map(|o| match o {
            Offer::Known { suite, .. } => Some(*suite),
            Offer::Unknown { .. } => None,
        })
    }

    /// `(ecdh_public, kem_encapsulation_key)` offered for `suite`.
    pub fn key_share(&self, suite: SuiteId) -> Option<(&[u8], &[u8])> {
        self.offers.iter().find_map(|o| match o {
            Offer::Known {
                suite: s,
                ecdh_public,
                kem_encapsulation_key,
            } if *s == suite => Some((&ecdh_public[..], &kem_encapsulation_key[..])),
            _ => None,
        })
    }
}

/// M2. The protocol version is implicit: always [`PROTOCOL_VERSION`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerHello {
    pub suite: SuiteId,
    pub server_nonce: [u8; NONCE_LEN],
    pub ecdh_public: Vec<u8>,
    pub kem_ciphertext: Vec<u8>,
    pub client_auth_required: bool,
    pub signature: Vec<u8>,
    pub confirmation_mac: Vec<u8>,
}

impl ServerHello {
    pub fn decode(frame: &[u8]) -> Result<Self, WireError> {
        Self::decode_body(frame_body(frame, MessageType::ServerHello)?)
    }

    pub fn decode_body(body: &[u8]) -> Result<Self, WireError> {
        check_max(MessageType::ServerHello, body.len())?;
        let mut r = Reader(body);
        r.version()?;
        let id = r.u16()?;
        let suite = SuiteId::from_wire_id(id).map_err(|_| WireError::UnknownSuite(id))?;
        let p = suite.params();
        let server_nonce = r.nonce()?;
        let ecdh_public = r.take(p.ecdh_public_key_len)?.to_vec();
        let kem_ciphertext = r.take(p.kem_ciphertext_len)?.to_vec();
        let client_auth_required = match r.u8()? {
            0 => false,
            1 => true,
            v => return Err(WireError::InvalidFlag(v)),
        };
        let signature = r.take(p.signature_len)?.to_vec();
        let confirmation_mac = r.take(p.hash_output_len)?.to_vec();
        r.finish()?;
        Ok(Self {
            suite,
            server_nonce,
            ecdh_public,
            kem_ciphertext,
            client_auth_required,
            signature,
            confirmation_mac,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut b = vec![PROTOCOL_VERSION];
        b.extend(self.suite.to_wire_bytes());
        b.extend(self.server_nonce);
        b.extend(&self.ecdh_public);
        b.extend(&self.kem_ciphertext);
        b.push(u8::from(self.client_auth_required));
        b.extend(&self.signature);
        b.extend(&self.confirmation_mac);
        canonical(self, frame(MessageType::ServerHello, b)?, Self::decode)
    }

    /// The first [`server_hello_signed_len`] bytes of the frame, built before the
    /// signature and MAC exist; `signature` and `confirmation_mac` are ignored.
    pub fn encode_signed_part(&self) -> Result<Vec<u8>, WireError> {
        let p = self.suite.params();
        let probe = Self {
            signature: vec![0; p.signature_len],
            confirmation_mac: vec![0; p.hash_output_len],
            ..self.clone()
        };
        let mut f = probe.encode()?;
        f.truncate(server_hello_signed_len(self.suite));
        Ok(f)
    }
}

/// M3, sent only when M2 set `client_auth_required`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientAuth {
    /// Suite chosen in M2; not carried on the wire.
    pub suite: SuiteId,
    /// Opaque: encrypted `key_id | signature` and the tag.
    pub ciphertext: Vec<u8>,
}

impl ClientAuth {
    pub fn decode(suite: SuiteId, frame: &[u8]) -> Result<Self, WireError> {
        Self::decode_body(suite, frame_body(frame, MessageType::ClientAuth)?)
    }

    pub fn decode_body(suite: SuiteId, body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader(body);
        let ciphertext = r.take(client_auth_body_len(suite))?.to_vec();
        r.finish()?;
        Ok(Self { suite, ciphertext })
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let f = frame(MessageType::ClientAuth, self.ciphertext.clone())?;
        canonical(self, f, |b| Self::decode(self.suite, b))
    }
}

/// Reason carried by an error frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorReason {
    NoAcceptableSuite,
    UnsupportedVersion,
    MalformedMessage,
    AuthenticationFailed,
    ClientAuthRequired,
    /// A code this build does not know (never a known code).
    Unknown(u8),
}

impl ErrorReason {
    const KNOWN: [ErrorReason; 5] = [
        Self::NoAcceptableSuite,
        Self::UnsupportedVersion,
        Self::MalformedMessage,
        Self::AuthenticationFailed,
        Self::ClientAuthRequired,
    ];

    pub const fn code(self) -> u8 {
        match self {
            Self::NoAcceptableSuite => 0x01,
            Self::UnsupportedVersion => 0x02,
            Self::MalformedMessage => 0x03,
            Self::AuthenticationFailed => 0x04,
            Self::ClientAuthRequired => 0x05,
            Self::Unknown(c) => c,
        }
    }

    pub fn from_code(code: u8) -> Self {
        Self::KNOWN
            .into_iter()
            .find(|r| r.code() == code)
            .unwrap_or(Self::Unknown(code))
    }

    /// Short human description of the reason, from the side that sent it (also the
    /// `Display` form).
    pub const fn description(self) -> &'static str {
        match self {
            Self::NoAcceptableSuite => {
                "no acceptable suite: none of the offered suites is accepted"
            }
            Self::UnsupportedVersion => "unsupported protocol version: protocol v2 is not spoken",
            Self::MalformedMessage => "malformed message: a handshake message could not be parsed",
            Self::AuthenticationFailed => "authentication failed",
            Self::ClientAuthRequired => "client authentication required",
            Self::Unknown(_) => "reason code unknown to this build",
        }
    }
}

impl std::fmt::Display for ErrorReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.description())
    }
}

/// Error frame: `0x04 | length 1 | reason`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErrorFrame {
    pub reason: ErrorReason,
}

impl ErrorFrame {
    pub fn decode(frame: &[u8]) -> Result<Self, WireError> {
        Self::decode_body(frame_body(frame, MessageType::Error)?)
    }

    pub fn decode_body(body: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader(body);
        let reason = ErrorReason::from_code(r.u8()?);
        r.finish()?;
        Ok(Self { reason })
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let f = frame(MessageType::Error, vec![self.reason.code()])?;
        canonical(self, f, Self::decode)
    }
}

/// Checks that `m2` starts like an M2 frame (type, announced length, version,
/// known suite) and returns the suite it claims.
fn m2_suite(m2: &[u8]) -> Result<SuiteId, WireError> {
    let head = m2
        .first_chunk::<{ HEADER_LEN + 3 }>()
        .ok_or(WireError::Truncated)?;
    let actual = MessageType::from_wire_id(head[0])?;
    if actual != MessageType::ServerHello {
        return Err(WireError::UnexpectedMessageType {
            expected: MessageType::ServerHello,
            actual,
        });
    }
    if head[HEADER_LEN] != PROTOCOL_VERSION {
        return Err(WireError::UnsupportedVersion(head[HEADER_LEN]));
    }
    let id = u16::from_be_bytes([head[HEADER_LEN + 1], head[HEADER_LEN + 2]]);
    let suite = SuiteId::from_wire_id(id).map_err(|_| WireError::UnknownSuite(id))?;
    let expected = server_hello_body_len(suite.params());
    let announced = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if announced != expected {
        return Err(WireError::FrameLength {
            expected,
            actual: announced,
        });
    }
    Ok(suite)
}

fn hash_parts(suite: SuiteId, expected: usize, m1: &[u8], m2: &[u8]) -> Result<Vec<u8>, WireError> {
    ClientHello::decode(m1)?;
    if m2.len() != expected {
        return Err(WireError::TranscriptLength {
            expected,
            actual: m2.len(),
        });
    }
    if expected == server_hello_signed_len(suite) {
        match m2[expected - 1] {
            0 | 1 => {}
            v => return Err(WireError::InvalidFlag(v)),
        }
    } else {
        ServerHello::decode(m2)?;
    }
    fn run<D: Digest>(m1: &[u8], m2: &[u8]) -> Vec<u8> {
        D::new()
            .chain_update(m1)
            .chain_update(m2)
            .finalize()
            .to_vec()
    }
    Ok(match suite.params().hash {
        HashAlgorithm::Sha256 => run::<Sha256>(m1, m2),
        HashAlgorithm::Sha384 => run::<Sha384>(m1, m2),
    })
}

/// `th = H(M1 frame || M2 frame up to the signature)`, over the exact bytes sent
/// or received. `m1_frame` must decode as a ClientHello and `m2_signed_part`
/// must be an M2 prefix of the suite it names; anything else is an error.
pub fn transcript_hash(m1_frame: &[u8], m2_signed_part: &[u8]) -> Result<Vec<u8>, WireError> {
    let suite = m2_suite(m2_signed_part)?;
    hash_parts(
        suite,
        server_hello_signed_len(suite),
        m1_frame,
        m2_signed_part,
    )
}

/// Input of the client authentication signature: `H(M1 frame || full M2 frame)`.
/// Both frames must decode.
pub fn client_auth_hash(m1_frame: &[u8], m2_frame: &[u8]) -> Result<Vec<u8>, WireError> {
    let suite = m2_suite(m2_frame)?;
    let len = HEADER_LEN + server_hello_body_len(suite.params());
    hash_parts(suite, len, m1_frame, m2_frame)
}
