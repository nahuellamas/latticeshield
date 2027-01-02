//! Encrypted channel: AES-256-GCM over a byte stream.
//!
//! Framing protocol v3:
//!   [1B frame type]  0x01 = DATA, 0x02 = KEY_ROTATE, 0x03 = END,
//!                    0x00 / 0x04+ = INVALID
//!
//! DATA frame:
//!   [0x01][4B u32 BE: ciphertext len][8B u64 BE: seq][12B nonce][N bytes ciphertext+GCM tag]
//!
//! KEY_ROTATE frame (61 bytes total):
//!   [0x02][12B GCM nonce][32B encrypted rotation nonce + 16B GCM tag]
//!
//! END frame (29 bytes total):
//!   [0x03][12B GCM nonce][16B GCM tag]
//!
//! Keys: the two traffic keys come from the v2 key schedule
//! (`handshake_v2::Session::into_traffic_keys`) and are used as they are: c2s (client
//! to bridge) and s2c (bridge to client). Each side encrypts with the key of its
//! sending direction and decrypts with the other, so a frame is never accepted by the
//! channel that wrote it, and the two directions never share a (key, nonce) pair.
//!
//! DATA nonce = seq (8B BE) || epoch (4B BE). The receiver recomputes it from the wire
//! seq and its own epoch and rejects a frame whose carried nonce differs.
//! GCM AAD = frame type byte || 8-byte BE seq, so the frame type is authenticated.
//! A seq is consumed before the frame is written, so a failed write never leads to the
//! same seq being sealed again.
//! A receiver accepts only the exact next seq of its direction's epoch (0 first): an
//! authenticated record with a higher seq means one was dropped, gives
//! [`FrameError::SequenceGap`], and every later read on that channel fails the same
//! way.
//!
//! Rotation is per direction (the TLS 1.3 KeyUpdate model). Each direction has its own
//! key, epoch and seq. KEY_ROTATE (61 bytes):
//! `[0x02][12B nonce = seq u64 BE || epoch u32 BE][32B sealed rotation salt + 16B
//! tag]`, AAD = 0x02 || seq; it takes the next seq of its direction (one counter for
//! DATA and KEY_ROTATE) and gets the same replay, nonce and exact-next checks as DATA,
//! so no record of that direction can be dropped before it. The next key is
//! `HKDF(ikm = current, salt = rotation salt, info = "latticeshield-v2 key rotation
//! c2s" (or "s2c") || suite_id (u16 BE))` with the suite hash (HKDF-SHA256 for 0x0001,
//! HKDF-SHA384 for 0x0002); the superseded key is zeroized. `send_key_rotate` writes
//! the frame and then re-keys the send direction (send epoch + 1, send seq 0);
//! `read_frame` re-keys the receive direction once the frame authenticates (receive
//! epoch + 1, receive seq 0) and returns `FrameResult::KeyRotate` (already applied).
//! The other direction is untouched, so its records in flight still decrypt and its
//! own sequence still detects drops.
//! Caller rule: after a read returns `KeyRotate`, call `send_key_rotate` once if
//! [`EncryptedChannel::send_epoch_behind`] is true. Two simultaneous rotations
//! leave both epochs at 1 and the query false on both sides.
//!
//! END is the authenticated last record of one direction (like the TLS close_notify):
//! an empty plaintext sealed as KEY_ROTATE seals its salt (nonce = seq || epoch, AAD =
//! 0x03 || seq), under the current key and epoch, with the next seq and the same
//! receive checks, so a reader can tell a peer that finished from a stream that was
//! cut. After sending it, every send on the channel fails with
//! [`FrameError::SendFinished`] and consumes no seq, and `send_epoch_behind` is false:
//! a finished direction owes no rotation answer. After receiving it, every read fails
//! with [`FrameError::RecvFinished`]. The other direction goes on, rotations included.
//!
//! Why no (direction key, nonce) repeats: each direction has its own key chain;
//! within an epoch every DATA, KEY_ROTATE and END frame consumes a distinct seq before any
//! I/O; each new epoch of a direction has a new key and different epoch bytes.
//!
//! Two ways to drive a channel, with the same bytes, checks and state changes: over byte
//! slices without I/O ([`EncryptedChannel::seal_frame`],
//! [`EncryptedChannel::seal_key_rotate`], [`EncryptedChannel::seal_end`],
//! [`EncryptedChannel::open_frame`]), and over an async stream (`write_frame`,
//! `send_key_rotate`, `send_end`, `read_frame`; cargo feature `transport`), which wraps
//! the first.
//!
//! Key confirmation: a server session is not proof that the client holds the session
//! keys (without client authentication a tampered M1 still yields one).
//! `transport::client_handshake` always sends one empty DATA record (c2s seq 0) and
//! `transport::server_handshake` returns only after that record authenticates.

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Nonce, Tag,
};
#[cfg(feature = "transport")]
use anyhow::Context;
use hkdf::Hkdf;
use sha2::{Sha256, Sha384};
#[cfg(feature = "transport")]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::schedule::TrafficKey;
use crate::suite::{HashAlgorithm, SuiteId};

const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const SEQ_LEN: usize = 8;
const ROTATION_NONCE_LEN: usize = 32;

const FRAME_DATA: u8 = 0x01;
const FRAME_KEY_ROTATE: u8 = 0x02;
const FRAME_END: u8 = 0x03;
/// Rotation labels, followed in `info` by the suite id (u16 BE).
const ROTATION_INFO_C2S: &[u8] = b"latticeshield-v2 key rotation c2s";
const ROTATION_INFO_S2C: &[u8] = b"latticeshield-v2 key rotation s2c";

/// Total wire size of a KEY_ROTATE frame:
/// [0x02][12B GCM nonce][32B encrypted rotation salt + 16B GCM tag] = 61 bytes
pub const KEY_ROTATE_FRAME_LEN: usize = 1 + NONCE_LEN + ROTATION_NONCE_LEN + TAG_LEN;

/// Total wire size of an END frame: [0x03][12B GCM nonce][16B GCM tag] = 29 bytes
pub const END_FRAME_LEN: usize = 1 + NONCE_LEN + TAG_LEN;

/// First part of a DATA header, enough to know the frame's length: type 1 | len 4.
const DATA_PREFIX_LEN: usize = 1 + 4;

/// DATA header before the ciphertext: type 1 | len 4 | seq 8 | nonce 12.
const DATA_HEADER_LEN: usize = DATA_PREFIX_LEN + SEQ_LEN + NONCE_LEN;

/// The DATA `len` field (ciphertext + tag) must lie in `TAG_LEN..=max + TAG_LEN`.
fn check_data_len(len: usize, max_frame_size: usize) -> Result<(), FrameError> {
    if len < TAG_LEN || len > max_frame_size + TAG_LEN {
        return Err(FrameError::Invalid(format!("frame len invalido: {len}")));
    }
    Ok(())
}

/// Total length announced by the frame header at the start of `buf`, buffered or not;
/// `Ok(None)` while the header is too short to tell.
fn announced_frame_len(buf: &[u8], max_frame_size: usize) -> Result<Option<usize>, FrameError> {
    let Some(&frame_type) = buf.first() else {
        return Ok(None);
    };
    match frame_type {
        FRAME_DATA => {
            let Some(len_bytes) = buf.get(1..DATA_PREFIX_LEN) else {
                return Ok(None);
            };
            let len = u32::from_be_bytes(len_bytes.try_into().expect("4 bytes")) as usize;
            check_data_len(len, max_frame_size)?;
            Ok(Some(DATA_HEADER_LEN + len))
        }
        FRAME_KEY_ROTATE => Ok(Some(KEY_ROTATE_FRAME_LEN)),
        FRAME_END => Ok(Some(END_FRAME_LEN)),
        other => Err(FrameError::Invalid(format!(
            "unknown frame type: {other:#04x}"
        ))),
    }
}

/// Total length of the frame at the start of `buf`, once all of it is buffered.
///
/// Building block for cancel-safe reads: append whatever a single `read` returns to a
/// buffer (a `read` is cancel-safe inside `select!`), then hand each complete frame
/// (`&buf[..n]`) to [`EncryptedChannel::open_frame`].
/// `Ok(None)`: more bytes are needed. `Err`: the header is one `open_frame` refuses
/// (unknown type, or a DATA length outside `16..=max_frame_size + 16`), with the same
/// error. `max_frame_size` must be the channel's.
pub fn complete_frame_len(buf: &[u8], max_frame_size: usize) -> Result<Option<usize>, FrameError> {
    let total = announced_frame_len(buf, max_frame_size)?;
    Ok(total.filter(|&n| buf.len() >= n))
}

/// Side of the connection a channel plays. Selects which traffic key sends and which receives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelRole {
    /// Client side (latticeshield-client, CLI, browser SDK): sends c2s, receives s2c.
    Client,
    /// Bridge side: sends s2c, receives c2s.
    Server,
}

/// `next = HKDF(ikm = current, salt = rotation salt, info)` with the suite hash, for
/// direction c2s or s2c.
fn ratchet(suite: SuiteId, current: &[u8; 32], salt: &[u8; 32], c2s: bool) -> Zeroizing<[u8; 32]> {
    let mut next = Zeroizing::new([0u8; 32]);
    let label = if c2s {
        ROTATION_INFO_C2S
    } else {
        ROTATION_INFO_S2C
    };
    let info: [&[u8]; 2] = [label, &suite.to_wire_bytes()];
    match suite.params().hash {
        HashAlgorithm::Sha256 => {
            Hkdf::<Sha256>::new(Some(salt), current).expand_multi_info(&info, next.as_mut())
        }
        HashAlgorithm::Sha384 => {
            Hkdf::<Sha384>::new(Some(salt), current).expand_multi_info(&info, next.as_mut())
        }
    }
    .expect("HKDF expand");
    next
}

/// DATA nonce: bytes 0..8 = seq BE, bytes 8..12 = epoch BE.
fn data_nonce(seq: u64, epoch: u32) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..SEQ_LEN].copy_from_slice(&seq.to_be_bytes());
    nonce[SEQ_LEN..].copy_from_slice(&epoch.to_be_bytes());
    nonce
}

/// GCM associated data for a frame: the frame type byte followed by the 8-byte BE seq.
/// Binding the type stops a frame being re-tagged.
fn frame_aad(frame_type: u8, seq: u64) -> [u8; 1 + SEQ_LEN] {
    let mut aad = [0u8; 1 + SEQ_LEN];
    aad[0] = frame_type;
    aad[1..].copy_from_slice(&seq.to_be_bytes());
    aad
}

/// Splits `nonce 12 | rest`; the caller checked the length.
fn split_nonce(bytes: &[u8]) -> (&[u8; NONCE_LEN], &[u8]) {
    bytes.split_first_chunk().expect("length checked")
}

/// The seq in the first 8 bytes of a frame's nonce.
fn nonce_seq(nonce: &[u8; NONCE_LEN]) -> u64 {
    u64::from_be_bytes(nonce[..SEQ_LEN].try_into().expect("8 bytes"))
}

/// Framing error: distinguishes Replay from I/O and AEAD failures.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("replay detected: received seq {received} <= last accepted {last_seen}")]
    Replay { received: u64, last_seen: u64 },
    #[error("AEAD decrypt failed (tampered ciphertext or AAD)")]
    AeadFailure,
    #[error("invalid frame: {0}")]
    Invalid(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// An authenticated record skipped `expected`; the channel is unusable.
    #[error("sequence gap: expected seq {expected}, received {received}")]
    SequenceGap { expected: u64, received: u64 },
    /// This side already sent its END record; nothing was sealed or written.
    #[error("send direction finished: an END record was already sent")]
    SendFinished,
    /// The peer already ended its direction with an END record; nothing may follow it.
    #[error("receive direction finished: the peer already sent its END record")]
    RecvFinished,
}

impl FrameError {
    /// The protocol error of a caller for which an END record has no meaning.
    pub fn unexpected_end() -> Self {
        Self::Invalid("unexpected END record".into())
    }
}

/// Result of reading one frame from the channel.
#[derive(Debug)]
pub enum FrameResult {
    /// Data frame: carries the decrypted plaintext.
    Data(Vec<u8>),
    /// Key rotation frame from the peer: carries the rotation salt. The receive
    /// direction is already re-keyed; see the caller rule in the module docs.
    KeyRotate([u8; 32]),
    /// The peer finished its direction with an authenticated END record: it sent
    /// everything it had to send, and nothing more follows.
    End,
}

pub struct EncryptedChannel {
    role: ChannelRole,
    suite: SuiteId,
    send_cipher: Aes256Gcm,
    recv_cipher: Aes256Gcm,
    /// Current send-direction key bytes, needed for the HKDF ratchet.
    /// Zeroizing wipes the superseded key when it is replaced.
    send_key: Zeroizing<[u8; 32]>,
    /// Current receive-direction key bytes (same treatment as `send_key`).
    recv_key: Zeroizing<[u8; 32]>,
    max_frame_size: usize,
    /// Monotonic count of frames sent. Consumed by seal_frame before any I/O.
    send_seq: u64,
    /// Last seq accepted by open_frame. Protects against replay.
    recv_seq: u64,
    /// Whether at least one frame was received in this key epoch.
    recv_initialized: bool,
    /// Send-direction epoch, embedded in nonce bytes 8..12; incremented by
    /// rekey_send().
    epoch: u32,
    /// Receive-direction epoch; incremented when open_frame() authenticates a
    /// KEY_ROTATE.
    recv_epoch: u32,
    /// The first gap seen as `(expected, received)`; once set, every read fails.
    gap: Option<(u64, u64)>,
    /// Our END was sealed; every send fails.
    send_finished: bool,
    /// The peer's END was accepted; every read fails.
    recv_finished: bool,
}

impl EncryptedChannel {
    /// Builds the channel for `role` from the protocol v2 traffic keys of a session of
    /// `suite` (`handshake_v2::Session::into_traffic_keys`); rotation uses the suite hash.
    /// Fails when the two keys are equal (compared in constant time).
    pub fn new_v2(
        suite: SuiteId,
        role: ChannelRole,
        c2s: TrafficKey,
        s2c: TrafficKey,
        max_frame_size: usize,
    ) -> Result<Self, FrameError> {
        let (a, b) = (c2s.as_bytes(), s2c.as_bytes());
        if a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0 {
            return Err(FrameError::Invalid("equal direction keys".into()));
        }
        let copy = |k: TrafficKey| Zeroizing::new(*k.as_bytes());
        let (send_key, recv_key) = match role {
            ChannelRole::Client => (copy(c2s), copy(s2c)),
            ChannelRole::Server => (copy(s2c), copy(c2s)),
        };
        Ok(Self {
            role,
            suite,
            send_cipher: Aes256Gcm::new((&*send_key).into()),
            recv_cipher: Aes256Gcm::new((&*recv_key).into()),
            send_key,
            recv_key,
            max_frame_size,
            send_seq: 0,
            recv_seq: 0,
            recv_initialized: false,
            epoch: 0,
            recv_epoch: 0,
            gap: None,
            send_finished: false,
            recv_finished: false,
        })
    }

    /// Encrypts `data` under the send key and appends the complete DATA frame to `out`.
    /// Layout: [0x01][4B len][8B seq][12B nonce][ciphertext][16B GCM tag]
    ///
    /// `data` longer than the channel's `max_frame_size` is refused with
    /// [`FrameError::Invalid`] and consumes no seq: a peer with the same limit would refuse
    /// the frame, and the next one would then be a gap. The caller sends the appended
    /// frames whole and in order: the seq is consumed even if they are never sent. On
    /// error `out` is as it was.
    pub fn seal_frame(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), FrameError> {
        self.check_send_open()?;
        if data.len() > self.max_frame_size {
            return Err(FrameError::Invalid(format!(
                "payload of {} bytes exceeds the channel limit of {} bytes",
                data.len(),
                self.max_frame_size
            )));
        }
        let nonce_bytes = data_nonce(self.send_seq, self.epoch);
        // len = ciphertext + TAG_LEN
        let len = (data.len() + TAG_LEN) as u32;

        let start = out.len();
        out.reserve(DATA_HEADER_LEN + data.len() + TAG_LEN);
        out.push(FRAME_DATA);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.send_seq.to_be_bytes());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(data);
        let sealed = self.send_cipher.encrypt_in_place_detached(
            Nonce::from_slice(&nonce_bytes),
            &frame_aad(FRAME_DATA, self.send_seq),
            &mut out[start + DATA_HEADER_LEN..],
        );
        let Ok(tag) = sealed else {
            out.truncate(start);
            return Err(FrameError::AeadFailure);
        };
        out.extend_from_slice(tag.as_slice());

        // Consume the seq before any I/O: if the write fails part-way, a retry must
        // never seal different data under the same (key, nonce).
        self.send_seq += 1;
        Ok(())
    }

    /// Appends an encrypted KEY_ROTATE frame to `out`, then re-keys the send direction:
    /// every later frame is sealed under the new key, so the appended frame must be sent
    /// before them. `salt` must be 32 fresh random bytes. On error `out` is as it was.
    pub fn seal_key_rotate(
        &mut self,
        salt: &[u8; ROTATION_NONCE_LEN],
        out: &mut Vec<u8>,
    ) -> Result<(), FrameError> {
        out.extend_from_slice(&self.seal_control_record(FRAME_KEY_ROTATE, salt)?);
        self.rekey_send(salt);
        Ok(())
    }

    /// Appends the END frame, the last one of the send direction, to `out`. Every later
    /// send fails with [`FrameError::SendFinished`]; receiving is not affected. On error
    /// `out` is as it was.
    pub fn seal_end(&mut self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        out.extend_from_slice(&self.seal_control_record(FRAME_END, &[])?);
        self.send_finished = true;
        Ok(())
    }

    /// Opens one complete frame, as delimited by [`complete_frame_len`], and advances the
    /// receive direction; a KEY_ROTATE is already applied when this returns. After an END
    /// every call fails with [`FrameError::RecvFinished`].
    ///
    /// Anything but exactly one frame is refused: a truncated one with the
    /// `UnexpectedEof` that `read_frame` gives on a stream that ends there, bytes after
    /// the frame with [`FrameError::Invalid`]. Only a [`FrameError::SequenceGap`] changes
    /// the channel, which then fails every later call the same way.
    pub fn open_frame(&mut self, frame: &[u8]) -> Result<FrameResult, FrameError> {
        let mut checked = 0;
        loop {
            let need = self.check_header(&frame[..checked])?;
            if need == checked {
                break;
            }
            if need > frame.len() {
                let eof = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "early eof");
                return Err(eof.into());
            }
            checked = need;
        }
        if frame.len() > checked {
            let extra = frame.len() - checked;
            return Err(FrameError::Invalid(format!(
                "{extra} bytes after the frame"
            )));
        }
        if frame[0] == FRAME_END {
            let (nonce, tag) = split_nonce(&frame[1..]);
            let wire_seq = nonce_seq(nonce);
            self.check_replay(wire_seq)?;
            self.open_record(FRAME_END, wire_seq, nonce, &mut [], tag)?;
            self.recv_finished = true;
            Ok(FrameResult::End)
        } else if frame[0] == FRAME_KEY_ROTATE {
            let (nonce, sealed) = split_nonce(&frame[1..]);
            let wire_seq = nonce_seq(nonce);
            self.check_replay(wire_seq)?;
            let (sealed_salt, tag) = sealed.split_at(ROTATION_NONCE_LEN);
            let mut salt: [u8; ROTATION_NONCE_LEN] = sealed_salt.try_into().expect("32 bytes");
            self.open_record(FRAME_KEY_ROTATE, wire_seq, nonce, &mut salt, tag)?;
            // The peer re-keyed its direction: re-key our receive side only.
            let recv_c2s = self.role == ChannelRole::Server;
            let next = ratchet(self.suite, &self.recv_key, &salt, recv_c2s);
            self.recv_cipher = Aes256Gcm::new((&*next).into());
            self.recv_key = next;
            self.recv_seq = 0;
            self.recv_initialized = false;
            self.recv_epoch = self.recv_epoch.wrapping_add(1);
            Ok(FrameResult::KeyRotate(salt))
        } else {
            // check_header already refused a replayed seq.
            let (seq, rest) = frame[DATA_PREFIX_LEN..].split_at(SEQ_LEN);
            let wire_seq = u64::from_be_bytes(seq.try_into().expect("8 bytes"));
            let (nonce, sealed) = split_nonce(rest);
            let (ciphertext, tag) = sealed.split_at(sealed.len() - TAG_LEN);
            let mut data = ciphertext.to_vec();
            self.open_record(FRAME_DATA, wire_seq, nonce, &mut data, tag)?;
            Ok(FrameResult::Data(data))
        }
    }

    /// Checks what the first bytes of a frame already allow (type, DATA length, DATA
    /// replay) and returns how many bytes the next check needs, or `head.len()` once
    /// `head` is the whole frame. Never asks for bytes past the end of the frame.
    fn check_header(&self, head: &[u8]) -> Result<usize, FrameError> {
        if let Some((expected, received)) = self.gap {
            return Err(FrameError::SequenceGap { expected, received });
        }
        if self.recv_finished {
            return Err(FrameError::RecvFinished);
        }
        if head.is_empty() {
            return Ok(1);
        }
        let Some(total) = announced_frame_len(head, self.max_frame_size)? else {
            return Ok(DATA_PREFIX_LEN);
        };
        if head[0] == FRAME_DATA {
            let Some(seq) = head.get(DATA_PREFIX_LEN..DATA_PREFIX_LEN + SEQ_LEN) else {
                return Ok(DATA_PREFIX_LEN + SEQ_LEN);
            };
            // Monotonic check: the first frame of an epoch bootstraps recv_seq;
            // afterwards the wire seq must be strictly greater than recv_seq.
            let wire_seq = u64::from_be_bytes(seq.try_into().expect("8 bytes"));
            self.check_replay(wire_seq)?;
        }
        Ok(total)
    }

    /// Checks the carried nonce, decrypts `buf` in place and records the seq.
    fn open_record(
        &mut self,
        frame_type: u8,
        wire_seq: u64,
        nonce: &[u8; NONCE_LEN],
        buf: &mut [u8],
        tag: &[u8],
    ) -> Result<(), FrameError> {
        // The nonce is never taken on trust: it must equal the one derived from
        // the wire seq and this side's epoch. Checked before any decryption.
        self.check_nonce(nonce, wire_seq)?;
        self.recv_cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(nonce),
                &frame_aad(frame_type, wire_seq),
                buf,
                Tag::from_slice(tag),
            )
            .map_err(|_| FrameError::AeadFailure)?;
        // Update recv_seq only after a successful decrypt (exact next).
        self.accept_seq(wire_seq)
    }

    /// Seals a KEY_ROTATE (`body` = the rotation salt) or END (empty `body`) frame under
    /// the current send key; does not re-key nor finish the direction.
    /// Layout: [type][12B GCM nonce][encrypted body][16B GCM tag].
    /// Nonce and AAD are those of a DATA frame with the next send seq, except for the
    /// type byte in the AAD; the seq is consumed before any I/O, like DATA.
    fn seal_control_record(&mut self, frame_type: u8, body: &[u8]) -> Result<Vec<u8>, FrameError> {
        self.check_send_open()?;
        let seq = self.send_seq;
        let nonce_bytes = data_nonce(seq, self.epoch);
        self.send_seq += 1;
        let mut frame = Vec::with_capacity(1 + NONCE_LEN + body.len() + TAG_LEN);
        frame.push(frame_type);
        frame.extend_from_slice(&nonce_bytes);
        frame.extend_from_slice(body);
        let tag = self
            .send_cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce_bytes),
                &frame_aad(frame_type, seq),
                &mut frame[1 + NONCE_LEN..],
            )
            .map_err(|_| FrameError::AeadFailure)?;
        frame.extend_from_slice(tag.as_slice());
        Ok(frame)
    }

    /// Re-keys our send direction only, right after its KEY_ROTATE frame.
    fn rekey_send(&mut self, salt: &[u8; ROTATION_NONCE_LEN]) {
        let send_c2s = self.role == ChannelRole::Client;
        let next = ratchet(self.suite, &self.send_key, salt, send_c2s);
        self.send_cipher = Aes256Gcm::new((&*next).into());
        self.send_key = next;
        self.send_seq = 0;
        self.epoch = self.epoch.wrapping_add(1);
    }

    /// Seals `data` with [`Self::seal_frame`] and writes the frame to `writer`.
    #[cfg(feature = "transport")]
    pub async fn write_frame(
        &mut self,
        writer: &mut (impl AsyncWrite + Unpin),
        data: &[u8],
    ) -> Result<(), FrameError> {
        let mut frame = Vec::new();
        self.seal_frame(data, &mut frame)?;
        writer.write_all(&frame).await?;
        writer.flush().await?;
        Ok(())
    }

    /// Reads one frame from `reader` and opens it with [`Self::open_frame`]. A header
    /// that is already refused fails without waiting for the rest of the frame.
    #[cfg(feature = "transport")]
    pub async fn read_frame(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
    ) -> Result<FrameResult, FrameError> {
        let mut frame = Vec::new();
        loop {
            let have = frame.len();
            let need = self.check_header(&frame)?;
            if need == have {
                break;
            }
            frame.resize(need, 0);
            reader.read_exact(&mut frame[have..]).await?;
        }
        self.open_frame(&frame)
    }

    /// Writes an encrypted KEY_ROTATE frame to `writer`, then re-keys the send direction.
    /// Same frame and state as [`Self::seal_key_rotate`], except that a failed write
    /// consumes the seq and leaves the send key as it was.
    #[cfg(feature = "transport")]
    pub async fn send_key_rotate(
        &mut self,
        writer: &mut (impl AsyncWrite + Unpin),
        salt: &[u8; ROTATION_NONCE_LEN],
    ) -> anyhow::Result<()> {
        let frame = self
            .seal_control_record(FRAME_KEY_ROTATE, salt)
            .context("seal KEY_ROTATE frame")?;
        let (header, sealed) = frame.split_at(1 + NONCE_LEN);
        let (sealed_salt, tag) = sealed.split_at(ROTATION_NONCE_LEN);
        for (part, what) in [
            (&header[..1], "write KEY_ROTATE type"),
            (&header[1..], "write KEY_ROTATE gcm_nonce"),
            (sealed_salt, "write KEY_ROTATE encrypted salt"),
            (tag, "write KEY_ROTATE tag"),
        ] {
            writer.write_all(part).await.context(what)?;
        }
        writer.flush().await.context("flush KEY_ROTATE")?;
        self.rekey_send(salt);
        Ok(())
    }

    /// Seals the END frame with [`Self::seal_end`] and writes it to `writer`. The send
    /// direction is finished even if the write fails: part of the frame may be out.
    #[cfg(feature = "transport")]
    pub async fn send_end(
        &mut self,
        writer: &mut (impl AsyncWrite + Unpin),
    ) -> Result<(), FrameError> {
        let mut frame = Vec::new();
        self.seal_end(&mut frame)?;
        writer.write_all(&frame).await?;
        writer.flush().await?;
        Ok(())
    }

    /// True when the peer rotated its direction more often than this side rotated
    /// its own (send epoch behind receive epoch). False once this side sent its END: no
    /// rotation answer is owed, nor possible.
    pub fn send_epoch_behind(&self) -> bool {
        !self.send_finished && self.epoch < self.recv_epoch
    }

    /// True once this side sealed its END: it can send nothing more.
    pub fn send_finished(&self) -> bool {
        self.send_finished
    }

    /// True once the peer's END was accepted: it sends nothing more.
    pub fn recv_finished(&self) -> bool {
        self.recv_finished
    }

    /// Nothing is sealed after our END.
    fn check_send_open(&self) -> Result<(), FrameError> {
        if self.send_finished {
            return Err(FrameError::SendFinished);
        }
        Ok(())
    }

    /// After the first record of an epoch, `wire_seq` must exceed the last one.
    fn check_replay(&self, wire_seq: u64) -> Result<(), FrameError> {
        if self.recv_initialized && wire_seq <= self.recv_seq {
            return Err(FrameError::Replay {
                received: wire_seq,
                last_seen: self.recv_seq,
            });
        }
        Ok(())
    }

    /// The carried nonce must be the one derived from the wire seq and our epoch.
    fn check_nonce(&self, nonce: &[u8; NONCE_LEN], wire_seq: u64) -> Result<(), FrameError> {
        if *nonce != data_nonce(wire_seq, self.recv_epoch) {
            return Err(FrameError::Invalid(format!(
                "nonce mismatch for seq {wire_seq} at epoch {}",
                self.recv_epoch
            )));
        }
        Ok(())
    }

    /// Records an authenticated seq; it must be the exact next one (0 first), checked
    /// only after authentication so a forged header cannot break the channel.
    fn accept_seq(&mut self, wire_seq: u64) -> Result<(), FrameError> {
        let expected = if self.recv_initialized {
            self.recv_seq.wrapping_add(1)
        } else {
            0
        };
        if wire_seq != expected {
            self.gap = Some((expected, wire_seq));
            return Err(FrameError::SequenceGap {
                expected,
                received: wire_seq,
            });
        }
        self.recv_seq = wire_seq;
        self.recv_initialized = true;
        Ok(())
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(all(test, feature = "transport"))]
mod tests {
    use super::*;
    use crate::schedule::{CombinerInput, KeySchedule, NONCE_LEN as SCHEDULE_NONCE_LEN};
    use std::io::Cursor;

    const SUITE: SuiteId = SuiteId::P384MlKem1024;
    const TEST_FRAME_SIZE: usize = 64 * 1024;

    /// Traffic keys `(c2s, s2c)` of a key schedule over fixed inputs of the suite's sizes.
    fn traffic_keys() -> (TrafficKey, TrafficKey) {
        let p = SUITE.params();
        let f = |len: usize, b: u8| vec![b; len];
        let (ss, kss, ct) = (
            f(p.ecdh_shared_secret_len, 1),
            f(p.kem_shared_secret_len, 2),
            f(p.kem_ciphertext_len, 3),
        );
        let (cp, sp, ek) = (
            f(p.ecdh_public_key_len, 4),
            f(p.ecdh_public_key_len, 5),
            f(p.kem_encapsulation_key_len, 6),
        );
        let input = CombinerInput {
            ecdh_shared_secret: &ss,
            kem_shared_secret: &kss,
            kem_ciphertext: &ct,
            client_ecdh_public: &cp,
            server_ecdh_public: &sp,
            kem_encapsulation_key: &ek,
        };
        KeySchedule::derive(
            SUITE,
            &input,
            &[7; SCHEDULE_NONCE_LEN],
            &[8; SCHEDULE_NONCE_LEN],
            &f(p.hash_output_len, 9),
        )
        .unwrap()
        .into_traffic_keys()
    }

    fn channel(role: ChannelRole) -> EncryptedChannel {
        let (c2s, s2c) = traffic_keys();
        EncryptedChannel::new_v2(SUITE, role, c2s, s2c, TEST_FRAME_SIZE).unwrap()
    }

    /// Client and server channels built from the same traffic keys.
    fn pair() -> (EncryptedChannel, EncryptedChannel) {
        (channel(ChannelRole::Client), channel(ChannelRole::Server))
    }

    /// Every piece of receive-relevant state, to prove a rejected frame changed nothing.
    #[derive(Debug, PartialEq)]
    struct Snapshot {
        send_seq: u64,
        recv_seq: u64,
        recv_initialized: bool,
        epoch: u32,
        recv_epoch: u32,
        gap: Option<(u64, u64)>,
        finished: (bool, bool),
        send_key: [u8; 32],
        recv_key: [u8; 32],
    }

    fn snapshot(ch: &EncryptedChannel) -> Snapshot {
        Snapshot {
            send_seq: ch.send_seq,
            recv_seq: ch.recv_seq,
            recv_initialized: ch.recv_initialized,
            epoch: ch.epoch,
            recv_epoch: ch.recv_epoch,
            gap: ch.gap,
            finished: (ch.send_finished, ch.recv_finished),
            send_key: *ch.send_key,
            recv_key: *ch.recv_key,
        }
    }

    async fn write(ch: &mut EncryptedChannel, data: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        ch.write_frame(&mut buf, data).await.unwrap();
        buf
    }

    async fn read_data(ch: &mut EncryptedChannel, wire: &[u8]) -> Vec<u8> {
        match ch.read_frame(&mut Cursor::new(wire)).await.unwrap() {
            FrameResult::Data(d) => d,
            other => panic!("expected Data, got {other:?}"),
        }
    }

    // ── Frame format tests ──────────────────────────────────────────────────

    #[tokio::test]
    async fn data_frame_has_0x01_prefix() {
        let (mut client, _) = pair();
        let buf = write(&mut client, b"hello").await;
        assert_eq!(buf[0], 0x01, "DATA frame must start with 0x01");
    }

    #[tokio::test]
    async fn key_rotate_frame_is_61_bytes_starting_0x02() {
        let (_, mut server) = pair();
        let mut buf = Vec::new();
        server
            .send_key_rotate(&mut buf, &[0xABu8; 32])
            .await
            .unwrap();
        assert_eq!(
            buf.len(),
            KEY_ROTATE_FRAME_LEN,
            "KEY_ROTATE frame must be 61 bytes"
        );
        assert_eq!(buf[0], 0x02, "KEY_ROTATE frame must start with 0x02");
    }

    #[tokio::test]
    async fn key_rotate_tampered_payload_returns_aead_failure() {
        let (mut client, mut server) = pair();
        let mut buf = Vec::new();
        server
            .send_key_rotate(&mut buf, &[0xABu8; 32])
            .await
            .unwrap();
        // Flip a byte in the encrypted payload (after [type=1B][gcm_nonce=12B])
        buf[14] ^= 0xFF;

        let before = snapshot(&client);
        let err = client.read_frame(&mut Cursor::new(buf)).await.unwrap_err();
        assert!(matches!(err, FrameError::AeadFailure), "got: {err:?}");
        assert_eq!(snapshot(&client), before);
    }

    #[tokio::test]
    async fn read_frame_data_roundtrip() {
        let (mut client, mut server) = pair();
        let payload = b"test payload for roundtrip";
        let wire = write(&mut client, payload).await;
        assert_eq!(read_data(&mut server, &wire).await, payload);
        let wire = write(&mut server, payload).await;
        assert_eq!(read_data(&mut client, &wire).await, payload);
    }

    #[tokio::test]
    async fn read_frame_key_rotate_roundtrip() {
        let (mut client, mut server) = pair();
        let rotation_nonce = [0x7Fu8; 32];
        let mut buf = Vec::new();
        server
            .send_key_rotate(&mut buf, &rotation_nonce)
            .await
            .unwrap();
        match client.read_frame(&mut Cursor::new(buf)).await.unwrap() {
            FrameResult::KeyRotate(received) => assert_eq!(received, rotation_nonce),
            other => panic!("expected KeyRotate, got {other:?}"),
        }
        // The receive direction is re-keyed on read; the send direction is not.
        assert_eq!((client.recv_epoch, client.epoch), (1, 0));
        assert_eq!(*client.recv_key, *server.send_key);
        assert!(client.send_epoch_behind());
    }

    #[tokio::test]
    async fn read_frame_unknown_type_0x00_returns_error() {
        let (mut client, _) = pair();
        let err = client
            .read_frame(&mut Cursor::new(vec![0x00u8]))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown frame type"), "got: {err}");
    }

    // ── complete_frame_len ──────────────────────────────────────────────────

    async fn written_frames() -> Vec<Vec<u8>> {
        let (mut client, _) = pair();
        let mut out = Vec::new();
        for data in [&b""[..], b"hello", &[7u8; 300]] {
            let mut f = Vec::new();
            client.write_frame(&mut f, data).await.unwrap();
            out.push(f);
        }
        let mut f = Vec::new();
        client.send_key_rotate(&mut f, &[9u8; 32]).await.unwrap();
        assert_eq!(f.len(), KEY_ROTATE_FRAME_LEN);
        out.push(f);
        out
    }

    #[tokio::test]
    async fn complete_frame_len_every_frame_type_and_prefix() {
        for frame in written_frames().await {
            for cut in 0..frame.len() {
                assert_eq!(
                    complete_frame_len(&frame[..cut], TEST_FRAME_SIZE).unwrap(),
                    None,
                    "prefix {cut} of a {}-byte frame",
                    frame.len()
                );
            }
            assert_eq!(
                complete_frame_len(&frame, TEST_FRAME_SIZE).unwrap(),
                Some(frame.len())
            );
            let mut more = frame.clone();
            more.extend_from_slice(&[0x01, 0, 0]);
            assert_eq!(
                complete_frame_len(&more, TEST_FRAME_SIZE).unwrap(),
                Some(frame.len())
            );
        }
    }

    #[tokio::test]
    async fn complete_frame_len_matches_what_read_frame_consumes() {
        let (mut client, mut server) = pair();
        let mut wire = Vec::new();
        client.write_frame(&mut wire, b"abc").await.unwrap();
        client.send_key_rotate(&mut wire, &[1u8; 32]).await.unwrap();
        client.write_frame(&mut wire, b"def").await.unwrap();
        let mut rest = wire.as_slice();
        while let Some(n) = complete_frame_len(rest, TEST_FRAME_SIZE).unwrap() {
            let mut one = &rest[..n];
            server.read_frame(&mut one).await.unwrap();
            assert!(one.is_empty(), "read_frame left bytes");
            rest = &rest[n..];
        }
        assert!(rest.is_empty());
    }

    #[test]
    fn complete_frame_len_rejects_out_of_range_data_length() {
        for len in [
            0usize,
            TAG_LEN - 1,
            TEST_FRAME_SIZE + TAG_LEN + 1,
            u32::MAX as usize,
        ] {
            let mut head = vec![FRAME_DATA];
            head.extend_from_slice(&(len as u32).to_be_bytes());
            for cut in 0..head.len() {
                assert_eq!(
                    complete_frame_len(&head[..cut], TEST_FRAME_SIZE).unwrap(),
                    None
                );
            }
            let err = complete_frame_len(&head, TEST_FRAME_SIZE).unwrap_err();
            assert!(
                matches!(&err, FrameError::Invalid(m) if *m == format!("frame len invalido: {len}")),
                "len {len}: {err:?}"
            );
        }
        // The bounds themselves are valid.
        for len in [TAG_LEN, TEST_FRAME_SIZE + TAG_LEN] {
            let mut head = vec![FRAME_DATA];
            head.extend_from_slice(&(len as u32).to_be_bytes());
            assert_eq!(complete_frame_len(&head, TEST_FRAME_SIZE).unwrap(), None);
        }
    }

    #[test]
    fn complete_frame_len_rejects_unknown_type() {
        for t in [0x00u8, 0x05, 0x04, 0x99, 0xff] {
            let err = complete_frame_len(&[t], TEST_FRAME_SIZE).unwrap_err();
            assert!(
                matches!(&err, FrameError::Invalid(m) if *m == format!("unknown frame type: {t:#04x}")),
                "type {t:#04x}: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn read_frame_reserved_type_returns_error() {
        let (mut client, _) = pair();
        let err = client
            .read_frame(&mut Cursor::new(vec![0x99u8]))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown frame type"), "got: {err}");
    }

    // ── Per-direction keys ──────────────────────────────────────────────────

    #[tokio::test]
    async fn reflected_data_frame_is_rejected() {
        for role in [ChannelRole::Client, ChannelRole::Server] {
            let mut ch = channel(role);
            let wire = write(&mut ch, b"reflect me").await;
            let before = snapshot(&ch);
            let err = ch.read_frame(&mut Cursor::new(wire)).await.unwrap_err();
            assert!(matches!(err, FrameError::AeadFailure), "{role:?}: {err:?}");
            assert_eq!(snapshot(&ch), before, "{role:?}: state changed");
        }
    }

    #[tokio::test]
    async fn first_frame_differs_per_direction_and_only_peer_decrypts() {
        let (mut client, mut server) = pair();
        let c_wire = write(&mut client, b"same plaintext").await;
        let s_wire = write(&mut server, b"same plaintext").await;
        // Same header (seq 0, epoch 0 nonce), different ciphertext+tag.
        assert_eq!(c_wire[..25], s_wire[..25]);
        assert_ne!(c_wire[25..], s_wire[25..]);

        // Each side rejects a frame of its own direction...
        let err = client
            .read_frame(&mut Cursor::new(&c_wire))
            .await
            .unwrap_err();
        assert!(matches!(err, FrameError::AeadFailure), "got: {err:?}");
        let err = server
            .read_frame(&mut Cursor::new(&s_wire))
            .await
            .unwrap_err();
        assert!(matches!(err, FrameError::AeadFailure), "got: {err:?}");
        // ...and accepts the peer's.
        assert_eq!(read_data(&mut server, &c_wire).await, b"same plaintext");
        assert_eq!(read_data(&mut client, &s_wire).await, b"same plaintext");
    }

    #[tokio::test]
    async fn key_rotate_from_wrong_direction_is_rejected() {
        let (mut client, mut server) = pair();
        // A server KEY_ROTATE reflected back to the server.
        let mut buf = Vec::new();
        server
            .send_key_rotate(&mut buf, &[0x11u8; 32])
            .await
            .unwrap();
        let before = snapshot(&server);
        let err = server.read_frame(&mut Cursor::new(&buf)).await.unwrap_err();
        assert!(matches!(err, FrameError::AeadFailure), "got: {err:?}");
        assert_eq!(snapshot(&server), before);

        // A client-written KEY_ROTATE fed to the client.
        let mut buf = Vec::new();
        client
            .send_key_rotate(&mut buf, &[0x22u8; 32])
            .await
            .unwrap();
        let before = snapshot(&client);
        let err = client.read_frame(&mut Cursor::new(&buf)).await.unwrap_err();
        assert!(matches!(err, FrameError::AeadFailure), "got: {err:?}");
        assert_eq!(snapshot(&client), before);
    }

    /// Builds a DATA frame correctly encrypted under `ch`'s send key but carrying `nonce`.
    fn frame_with_nonce(ch: &EncryptedChannel, seq: u64, nonce: [u8; 12], pt: &[u8]) -> Vec<u8> {
        let mut buf = pt.to_vec();
        let tag = ch
            .send_cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                &frame_aad(FRAME_DATA, seq),
                &mut buf,
            )
            .unwrap();
        let mut wire = vec![FRAME_DATA];
        wire.extend_from_slice(&((buf.len() + TAG_LEN) as u32).to_be_bytes());
        wire.extend_from_slice(&seq.to_be_bytes());
        wire.extend_from_slice(&nonce);
        wire.extend_from_slice(&buf);
        wire.extend_from_slice(tag.as_slice());
        wire
    }

    #[tokio::test]
    async fn carried_nonce_not_matching_seq_and_epoch_is_rejected() {
        let (client, mut server) = pair();
        // Wrong epoch (1 while the receiver is at 0), and wrong seq bytes.
        for nonce in [data_nonce(0, 1), data_nonce(5, 0)] {
            let wire = frame_with_nonce(&client, 0, nonce, b"forged nonce");
            let before = snapshot(&server);
            let err = server.read_frame(&mut Cursor::new(wire)).await.unwrap_err();
            assert!(
                matches!(&err, FrameError::Invalid(m) if m.contains("nonce mismatch")),
                "got: {err:?}"
            );
            assert_eq!(snapshot(&server), before);
        }
        // Control: the same construction with the expected nonce is accepted.
        let wire = frame_with_nonce(&client, 0, data_nonce(0, 0), b"ok");
        assert_eq!(read_data(&mut server, &wire).await, b"ok");
    }

    // ── Frame type authentication ───────────────────────────────────────────

    #[tokio::test]
    async fn data_frame_retagged_as_key_rotate_is_rejected() {
        // A 32-byte DATA payload has exactly the KEY_ROTATE body layout, and its nonce is
        // the one for seq 0 at epoch 0: only the AAD can tell them apart.
        let (mut client, mut server) = pair();
        let data = write(&mut server, &[0x77u8; 32]).await;
        let mut retagged = vec![FRAME_KEY_ROTATE];
        retagged.extend_from_slice(&data[13..]);
        assert_eq!(retagged.len(), KEY_ROTATE_FRAME_LEN);

        let before = snapshot(&client);
        let err = client
            .read_frame(&mut Cursor::new(retagged))
            .await
            .unwrap_err();
        assert!(matches!(err, FrameError::AeadFailure), "got: {err:?}");
        assert_eq!(snapshot(&client), before);
    }

    #[tokio::test]
    async fn key_rotate_frame_retagged_as_data_is_rejected() {
        // A fresh KEY_ROTATE carries the DATA nonce for seq 0 at epoch 0, so the nonce
        // check passes and only the AAD can tell the frame types apart.
        let (mut client, mut server) = pair();
        let mut kr = Vec::new();
        server
            .send_key_rotate(&mut kr, &[0x77u8; 32])
            .await
            .unwrap();
        assert_eq!(kr[1..13], data_nonce(0, 0));
        let mut retagged = vec![FRAME_DATA];
        retagged.extend_from_slice(&((ROTATION_NONCE_LEN + TAG_LEN) as u32).to_be_bytes());
        retagged.extend_from_slice(&0u64.to_be_bytes());
        retagged.extend_from_slice(&kr[1..]);

        let before = snapshot(&client);
        let err = client
            .read_frame(&mut Cursor::new(retagged))
            .await
            .unwrap_err();
        assert!(matches!(err, FrameError::AeadFailure), "got: {err:?}");
        assert_eq!(snapshot(&client), before);
    }

    // ── Failed writes ───────────────────────────────────────────────────────

    /// Accepts every byte, then fails the flush once.
    struct FlushFailsOnce(Vec<u8>, bool);

    impl AsyncWrite for FlushFailsOnce {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.0.extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if std::mem::replace(&mut self.1, false) {
                return std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
            }
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn failed_write_never_reuses_its_sequence_number() {
        let (mut client, mut server) = pair();
        let mut sink = FlushFailsOnce(Vec::new(), true);
        let err = client
            .write_frame(&mut sink, b"first plaintext")
            .await
            .unwrap_err();
        assert!(matches!(err, FrameError::Io(_)), "got: {err:?}");
        let failed = std::mem::take(&mut sink.0);
        assert_eq!(
            client.send_seq, 1,
            "the failed frame's seq must be consumed"
        );

        client
            .write_frame(&mut sink, b"OTHER plaintext")
            .await
            .unwrap();
        let retry = sink.0;
        assert_eq!(u64::from_be_bytes(failed[5..13].try_into().unwrap()), 0);
        assert_eq!(u64::from_be_bytes(retry[5..13].try_into().unwrap()), 1);
        assert_ne!(
            failed[13..25],
            retry[13..25],
            "nonce reused after a failed write"
        );
        // The peer never got seq 0, so the retry is refused as a gap, not decrypted
        // under a reused nonce.
        let err = server
            .read_frame(&mut Cursor::new(&retry))
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                FrameError::SequenceGap {
                    expected: 0,
                    received: 1
                }
            ),
            "got: {err:?}"
        );
    }

    // ── END ─────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn refusals_after_end_change_nothing_and_consume_no_seq() {
        let (mut client, mut server) = pair();
        let late = write(&mut client, b"late").await;
        let (mut client, _) = pair();
        let mut end = Vec::new();
        client.seal_end(&mut end).unwrap();
        assert!(matches!(server.open_frame(&end), Ok(FrameResult::End)));

        let before = snapshot(&client);
        assert_eq!((before.send_seq, before.finished), (1, (true, false)));
        let mut out = Vec::new();
        for r in [
            client.seal_frame(b"late", &mut out),
            client.seal_key_rotate(&[1; 32], &mut out),
            client.seal_end(&mut out),
        ] {
            assert!(matches!(r, Err(FrameError::SendFinished)), "{r:?}");
        }
        assert!(out.is_empty());
        assert_eq!(snapshot(&client), before);

        let before = snapshot(&server);
        assert_eq!((before.recv_seq, before.finished), (0, (false, true)));
        for frame in [&end, &late] {
            let r = server.open_frame(frame);
            assert!(matches!(r, Err(FrameError::RecvFinished)), "{r:?}");
        }
        assert_eq!(snapshot(&server), before);
    }

    // ── Seq number tests ────────────────────────────────────────────────────

    #[tokio::test]
    async fn seq_increments_monotonically() {
        let (mut channel, _) = pair();
        let mut buf = Vec::new();

        channel.write_frame(&mut buf, b"frame-0").await.unwrap();
        // seq is at bytes 5..13 (after type[1] + len[4])
        let seq0 = u64::from_be_bytes(buf[1 + 4..1 + 4 + 8].try_into().unwrap());
        assert_eq!(seq0, 0, "first frame must have seq=0");
        assert_eq!(channel.send_seq, 1, "send_seq must be 1 after first write");

        channel.write_frame(&mut buf, b"frame-1").await.unwrap();
        // frame 0 = 1+4+8+12+len bytes; len = plaintext(7) + TAG_LEN(16) = 23
        let frame0_len = 1 + 4 + 8 + 12 + (7 + TAG_LEN);
        let seq1 = u64::from_be_bytes(
            buf[frame0_len + 1 + 4..frame0_len + 1 + 4 + 8]
                .try_into()
                .unwrap(),
        );
        assert_eq!(seq1, 1, "second frame must have seq=1");
        assert_eq!(channel.send_seq, 2, "send_seq must be 2 after second write");
    }

    #[tokio::test]
    async fn replay_frame_rejected() {
        let (mut writer, mut reader) = pair();
        let wire = write(&mut writer, b"secret").await;

        read_data(&mut reader, &wire).await;
        let err = reader
            .read_frame(&mut Cursor::new(&wire))
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                FrameError::Replay {
                    received: 0,
                    last_seen: 0
                }
            ),
            "expected Replay, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn post_rotation_seq_resets() {
        let (mut ch, _) = pair();
        let mut buf = Vec::new();
        ch.write_frame(&mut buf, b"a").await.unwrap();
        ch.write_frame(&mut buf, b"b").await.unwrap();
        ch.write_frame(&mut buf, b"c").await.unwrap();
        assert_eq!(ch.send_seq, 3);

        let mut kr = Vec::new();
        ch.send_key_rotate(&mut kr, &[0xDEu8; 32]).await.unwrap();
        // The KEY_ROTATE took seq 3 of epoch 0; the send direction then restarts.
        assert_eq!(kr[1..13], data_nonce(3, 0));
        assert_eq!(
            ch.send_seq, 0,
            "send_seq must reset to 0 after send_key_rotate"
        );
        assert_eq!((ch.epoch, ch.recv_epoch), (1, 0), "receive side untouched");

        let buf2 = write(&mut ch, b"post-rotate").await;
        let seq = u64::from_be_bytes(buf2[1 + 4..1 + 4 + 8].try_into().unwrap());
        assert_eq!(seq, 0, "first frame after rotation must have seq=0");
        assert_eq!(buf2[13..25], data_nonce(0, 1));
    }

    #[tokio::test]
    async fn tampered_seq_is_rejected() {
        // Flipping the seq changes both the AAD and the expected nonce: the nonce check
        // rejects it before decryption.
        let (mut writer, mut reader) = pair();
        let mut wire = write(&mut writer, b"tamper-me").await;
        wire[5] ^= 0xFF;
        let before = snapshot(&reader);
        let err = reader.read_frame(&mut Cursor::new(wire)).await.unwrap_err();
        assert!(
            matches!(&err, FrameError::Invalid(m) if m.contains("nonce mismatch")),
            "got: {err:?}"
        );
        assert_eq!(snapshot(&reader), before);
    }

    #[tokio::test]
    async fn tampered_seq_and_nonce_returns_aead_failure() {
        // Rewriting seq and nonce consistently still fails: seq is authenticated as AAD.
        let (mut writer, mut reader) = pair();
        let mut wire = write(&mut writer, b"tamper-me").await;
        wire[5] ^= 0xFF;
        wire[13] ^= 0xFF;
        let err = reader.read_frame(&mut Cursor::new(wire)).await.unwrap_err();
        assert!(matches!(err, FrameError::AeadFailure), "got: {err:?}");
    }

    #[tokio::test]
    async fn key_rotate_replay_is_rejected() {
        let (mut receiver, mut sender) = pair();
        let mut buf = Vec::new();
        sender
            .send_key_rotate(&mut buf, &[0xCCu8; 32])
            .await
            .unwrap();

        receiver.read_frame(&mut Cursor::new(&buf)).await.unwrap();
        // The receiver is now at epoch 1; the frame carries the epoch-0 nonce.
        let before = snapshot(&receiver);
        let err = receiver
            .read_frame(&mut Cursor::new(&buf))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, FrameError::Invalid(m) if m.contains("nonce mismatch")),
            "got: {err:?}"
        );
        assert_eq!(snapshot(&receiver), before);
    }

    #[tokio::test]
    async fn normal_sequential_receive() {
        let (mut chan_a, mut chan_b) = pair();
        let mut wire = Vec::new();
        chan_a.write_frame(&mut wire, b"msg-0").await.unwrap();
        chan_a.write_frame(&mut wire, b"msg-1").await.unwrap();
        chan_a.write_frame(&mut wire, b"msg-2").await.unwrap();

        let mut cursor = Cursor::new(wire);
        chan_b.read_frame(&mut cursor).await.unwrap();
        chan_b.read_frame(&mut cursor).await.unwrap();
        chan_b.read_frame(&mut cursor).await.unwrap();
        assert_eq!(
            chan_b.recv_seq, 2,
            "recv_seq must be 2 after reading seq 0,1,2"
        );
    }

    #[tokio::test]
    async fn out_of_order_recv_seq_nonzero_rejected() {
        let (mut writer, mut reader) = pair();
        let wire0 = write(&mut writer, b"msg-0").await;
        let wire1 = write(&mut writer, b"msg-1").await;
        let wire2 = write(&mut writer, b"msg-2").await;

        read_data(&mut reader, &wire0).await;
        read_data(&mut reader, &wire1).await;
        read_data(&mut reader, &wire2).await;
        assert_eq!(reader.recv_seq, 2);

        let err = reader
            .read_frame(&mut Cursor::new(wire1))
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                FrameError::Replay {
                    received: 1,
                    last_seen: 2
                }
            ),
            "expected Replay{{received:1, last_seen:2}}, got: {err:?}"
        );
    }
}
