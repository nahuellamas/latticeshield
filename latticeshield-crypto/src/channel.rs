//! Encrypted channel: AES-256-GCM over a byte stream.
//!
//! Framing protocol v3:
//!   [1B frame type]  0x01 = DATA, 0x02 = KEY_ROTATE, 0x00 / 0x03+ = INVALID
//!
//! DATA frame:
//!   [0x01][4B u32 BE: ciphertext len][8B u64 BE: seq][12B nonce][N bytes ciphertext+GCM tag]
//!
//! KEY_ROTATE frame (61 bytes total):
//!   [0x02][12B GCM nonce][32B encrypted rotation nonce + 16B GCM tag]
//!
//! Key schedule: the 32-byte session key from the hybrid PQC handshake is never used
//! directly. Two traffic keys are derived from it with HKDF-SHA256 expand (session key
//! as PRK): `latticeshield-v1-traffic-c2s` (client to bridge) and
//! `latticeshield-v1-traffic-s2c` (bridge to client). Each side encrypts with the key of
//! its sending direction and decrypts with the other, so a frame is never accepted by
//! the channel that wrote it, and the two directions never share a (key, nonce) pair.
//!
//! DATA nonce = seq (8B BE) || epoch (4B BE). The receiver recomputes it from the wire
//! seq and its own epoch and rejects a frame whose carried nonce differs.
//! GCM AAD = frame type byte || 8-byte BE counter (DATA seq or KEY_ROTATE counter), so the
//! frame type is authenticated. A DATA seq is consumed before the frame is written, so a
//! failed write never leads to the same seq being sealed again.
//! rotate_key() ratchets each direction key separately with HKDF-SHA256 and zeroizes
//! the previous keys. Both DATA counters (send_seq, recv_seq) reset to 0 in rotate_key().
//! The KEY_ROTATE counters (key_rotate_send_seq, key_rotate_recv_seq) persist across
//! rotations to prevent cross-epoch replay.
//!
//! Protocol v2 ([`EncryptedChannel::new_v2`]): the two traffic keys come from the v2
//! key schedule (`handshake_v2::Session::into_traffic_keys`) and are used as they are.
//! Rotation uses the suite hash (HKDF-SHA256 for 0x0001, HKDF-SHA384 for 0x0002) with
//! `info = "latticeshield-v2 key rotation c2s" (or "s2c") || suite_id (u16 BE)`; the
//! record format, nonces and AAD are the ones above. A v1 and a v2 channel never
//! share keys, so they never read each other's frames.
//! A v2 receiver accepts only the exact next seq of its direction's epoch (0 first):
//! an authenticated record with a higher seq means one was dropped, gives
//! [`FrameError::SequenceGap`], and every later read on that channel fails the same
//! way. A v1 receiver keeps accepting gaps.
//!
//! v2 rotation is per direction (the TLS 1.3 KeyUpdate model). Each direction has
//! its own key, epoch and seq. KEY_ROTATE (61 bytes, same layout as v1):
//! `[0x02][12B nonce = seq u64 BE || epoch u32 BE][32B sealed rotation salt + 16B
//! tag]`, AAD = 0x02 || seq; it takes the next seq of its direction (one counter for
//! DATA and KEY_ROTATE) and gets the same replay, nonce and exact-next checks as DATA,
//! so no record of that direction can be dropped before it. `send_key_rotate` writes
//! the frame and then re-keys the send direction (send epoch + 1, send seq 0);
//! `read_frame` re-keys the receive direction once the frame authenticates (receive
//! epoch + 1, receive seq 0) and returns `FrameResult::KeyRotate` (already applied).
//! The other direction is untouched, so its records in flight still decrypt and its
//! own sequence still detects drops. `rotate_key` is a no-op on a v2 channel.
//! Caller rule: after a read returns `KeyRotate`, call `send_key_rotate` once if
//! [`EncryptedChannel::send_epoch_behind`] is true. Two simultaneous rotations
//! leave both epochs at 1 and the query false on both sides.
//! Why no (direction key, nonce) repeats: each direction has its own key chain;
//! within an epoch every DATA and KEY_ROTATE frame consumes a distinct seq before any
//! I/O; each new epoch of a direction has a new key and different epoch bytes.
//! The v1 KEY_ROTATE (random nonce, separate counter in the AAD, both directions
//! re-keyed by the caller's `rotate_key`) is unchanged.
//!
//! Key confirmation: a server session is not proof that the client holds the session
//! keys (without client authentication a tampered M1 still yields one).
//! `transport::client_handshake` always sends one empty DATA record (c2s seq 0) and
//! `transport::server_handshake` returns only after that record authenticates.

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes256Gcm, Nonce, Tag,
};
use anyhow::Context;
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::{Sha256, Sha384};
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
const TRAFFIC_INFO_C2S: &[u8] = b"latticeshield-v1-traffic-c2s";
const TRAFFIC_INFO_S2C: &[u8] = b"latticeshield-v1-traffic-s2c";
const ROTATION_INFO_C2S: &[u8] = b"latticeshield-v1-key-rotation-c2s";
const ROTATION_INFO_S2C: &[u8] = b"latticeshield-v1-key-rotation-s2c";
/// v2 rotation labels, followed in `info` by the suite id (u16 BE).
const V2_ROTATION_INFO_C2S: &[u8] = b"latticeshield-v2 key rotation c2s";
const V2_ROTATION_INFO_S2C: &[u8] = b"latticeshield-v2 key rotation s2c";

/// Total wire size of a KEY_ROTATE frame:
/// [0x02][12B GCM nonce][32B encrypted rotation nonce + 16B GCM tag] = 61 bytes
pub const KEY_ROTATE_FRAME_LEN: usize = 1 + NONCE_LEN + ROTATION_NONCE_LEN + TAG_LEN;

/// DATA header before the ciphertext: type 1 | len 4 | seq 8 | nonce 12.
const DATA_HEADER_LEN: usize = 1 + 4 + SEQ_LEN + NONCE_LEN;

/// The DATA `len` field (ciphertext + tag) must lie in `TAG_LEN..=max + TAG_LEN`.
fn check_data_len(len: usize, max_frame_size: usize) -> Result<(), FrameError> {
    if len < TAG_LEN || len > max_frame_size + TAG_LEN {
        return Err(FrameError::Invalid(format!("frame len invalido: {len}")));
    }
    Ok(())
}

/// Total length of the frame at the start of `buf`, once all of it is buffered.
///
/// Building block for cancel-safe reads: append whatever a single `read` returns to a
/// buffer (a `read` is cancel-safe inside `select!`), then hand each complete frame
/// (`&buf[..n]`) to [`EncryptedChannel::read_frame`], which then never waits on I/O.
/// `Ok(None)`: more bytes are needed. `Err`: the header is one `read_frame` refuses
/// (unknown type, or a DATA length outside `16..=max_frame_size + 16`), with the same
/// error. `max_frame_size` must be the channel's.
pub fn complete_frame_len(buf: &[u8], max_frame_size: usize) -> Result<Option<usize>, FrameError> {
    let Some(&frame_type) = buf.first() else {
        return Ok(None);
    };
    let total = match frame_type {
        FRAME_DATA => {
            let Some(len_bytes) = buf.get(1..5) else {
                return Ok(None);
            };
            let len = u32::from_be_bytes(len_bytes.try_into().expect("4 bytes")) as usize;
            check_data_len(len, max_frame_size)?;
            DATA_HEADER_LEN + len
        }
        FRAME_KEY_ROTATE => KEY_ROTATE_FRAME_LEN,
        other => {
            return Err(FrameError::Invalid(format!(
                "unknown frame type: {other:#04x}"
            )))
        }
    };
    Ok((buf.len() >= total).then_some(total))
}

/// Side of the connection a channel plays. Selects which traffic key sends and which receives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelRole {
    /// Client side (latticeshield-client, CLI, browser SDK): sends c2s, receives s2c.
    Client,
    /// Bridge side: sends s2c, receives c2s.
    Server,
}

/// Derives the two traffic keys `(c2s, s2c)` from the handshake session key with
/// HKDF-SHA256 expand, using the session key as PRK.
pub fn traffic_keys(session_key: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let hkdf = Hkdf::<Sha256>::from_prk(session_key).expect("32-byte PRK is valid for SHA-256");
    let mut c2s = Zeroizing::new([0u8; 32]);
    let mut s2c = Zeroizing::new([0u8; 32]);
    hkdf.expand(TRAFFIC_INFO_C2S, c2s.as_mut())
        .expect("HKDF expand");
    hkdf.expand(TRAFFIC_INFO_S2C, s2c.as_mut())
        .expect("HKDF expand");
    (c2s, s2c)
}

/// How [`EncryptedChannel::rotate_key`] derives the next key of a direction.
#[derive(Clone, Copy)]
enum Ratchet {
    /// HKDF-SHA256 with the v1 labels.
    V1,
    /// HKDF with the suite hash, v2 labels and the suite id.
    V2(SuiteId),
}

/// `next = HKDF(ikm = current, salt = rotation nonce, info)` for direction c2s or s2c.
fn ratchet(kind: Ratchet, current: &[u8; 32], nonce: &[u8; 32], c2s: bool) -> Zeroizing<[u8; 32]> {
    let mut next = Zeroizing::new([0u8; 32]);
    match kind {
        Ratchet::V1 => {
            let info = if c2s {
                ROTATION_INFO_C2S
            } else {
                ROTATION_INFO_S2C
            };
            Hkdf::<Sha256>::new(Some(nonce), current).expand(info, next.as_mut())
        }
        Ratchet::V2(suite) => {
            let label = if c2s {
                V2_ROTATION_INFO_C2S
            } else {
                V2_ROTATION_INFO_S2C
            };
            let info: [&[u8]; 2] = [label, &suite.to_wire_bytes()];
            match suite.params().hash {
                HashAlgorithm::Sha256 => Hkdf::<Sha256>::new(Some(nonce), current)
                    .expand_multi_info(&info, next.as_mut()),
                HashAlgorithm::Sha384 => Hkdf::<Sha384>::new(Some(nonce), current)
                    .expand_multi_info(&info, next.as_mut()),
            }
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

/// GCM associated data for a frame: the frame type byte followed by the 8-byte BE counter
/// (DATA seq or KEY_ROTATE counter). Binding the type stops a frame being re-tagged.
fn frame_aad(frame_type: u8, counter: u64) -> [u8; 1 + SEQ_LEN] {
    let mut aad = [0u8; 1 + SEQ_LEN];
    aad[0] = frame_type;
    aad[1..].copy_from_slice(&counter.to_be_bytes());
    aad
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
    /// v2 only: an authenticated record skipped `expected`; the channel is unusable.
    #[error("sequence gap: expected seq {expected}, received {received}")]
    SequenceGap { expected: u64, received: u64 },
}

/// Result of reading one frame from the channel.
#[derive(Debug)]
pub enum FrameResult {
    /// Data frame: carries the decrypted plaintext.
    Data(Vec<u8>),
    /// Key rotation frame: carries the rotation nonce.
    /// The server generates it; the client applies it with rotate_key().
    #[allow(dead_code)]
    KeyRotate([u8; 32]),
}

pub struct EncryptedChannel {
    role: ChannelRole,
    ratchet: Ratchet,
    send_cipher: Aes256Gcm,
    recv_cipher: Aes256Gcm,
    /// Current send-direction key bytes, needed for the HKDF ratchet in rotate_key().
    /// Zeroizing wipes the superseded key when it is replaced.
    send_key: Zeroizing<[u8; 32]>,
    /// Current receive-direction key bytes (same treatment as `send_key`).
    recv_key: Zeroizing<[u8; 32]>,
    max_frame_size: usize,
    /// Monotonic count of frames sent. Consumed by write_frame before any I/O.
    send_seq: u64,
    /// Last seq accepted by read_frame. Protects against replay.
    recv_seq: u64,
    /// Whether at least one frame was received in this key epoch.
    recv_initialized: bool,
    /// Monotonic count of KEY_ROTATE frames sent. GCM AAD; NOT reset by rotate_key().
    key_rotate_send_seq: u64,
    /// Monotonic count of KEY_ROTATE frames received. GCM AAD; NOT reset by rotate_key().
    key_rotate_recv_seq: u64,
    /// Send-direction epoch, embedded in nonce bytes 8..12. v1: incremented by
    /// rotate_key() together with `recv_epoch`; v2: by send_key_rotate().
    epoch: u32,
    /// Receive-direction epoch. v1: always equal to `epoch`; v2: incremented when
    /// read_frame() authenticates a KEY_ROTATE.
    recv_epoch: u32,
    /// v2: the first gap seen as `(expected, received)`; once set, every read fails.
    gap: Option<(u64, u64)>,
}

impl EncryptedChannel {
    /// Builds the channel for `role` from the handshake session key.
    pub fn new(session_key: &[u8; 32], role: ChannelRole, max_frame_size: usize) -> Self {
        let (c2s, s2c) = traffic_keys(session_key);
        Self::with_keys(role, Ratchet::V1, c2s, s2c, max_frame_size)
    }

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
        Ok(Self::with_keys(
            role,
            Ratchet::V2(suite),
            copy(c2s),
            copy(s2c),
            max_frame_size,
        ))
    }

    fn with_keys(
        role: ChannelRole,
        ratchet: Ratchet,
        c2s: Zeroizing<[u8; 32]>,
        s2c: Zeroizing<[u8; 32]>,
        max_frame_size: usize,
    ) -> Self {
        let (send_key, recv_key) = match role {
            ChannelRole::Client => (c2s, s2c),
            ChannelRole::Server => (s2c, c2s),
        };
        Self {
            role,
            ratchet,
            send_cipher: Aes256Gcm::new((&*send_key).into()),
            recv_cipher: Aes256Gcm::new((&*recv_key).into()),
            send_key,
            recv_key,
            max_frame_size,
            send_seq: 0,
            recv_seq: 0,
            recv_initialized: false,
            key_rotate_send_seq: 0,
            key_rotate_recv_seq: 0,
            epoch: 0,
            recv_epoch: 0,
            gap: None,
        }
    }

    /// Encrypts `data` under the send key and writes a v3 DATA frame to `writer`.
    /// Layout: [0x01][4B len][8B seq][12B nonce][ciphertext][16B GCM tag]
    pub async fn write_frame(
        &mut self,
        writer: &mut (impl AsyncWrite + Unpin),
        data: &[u8],
    ) -> Result<(), FrameError> {
        let seq_be = self.send_seq.to_be_bytes();
        let nonce_bytes = data_nonce(self.send_seq, self.epoch);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let mut buf = data.to_vec();
        let tag = self
            .send_cipher
            .encrypt_in_place_detached(nonce, &frame_aad(FRAME_DATA, self.send_seq), &mut buf)
            .map_err(|_| FrameError::AeadFailure)?;

        // len = ciphertext + TAG_LEN
        let len = (buf.len() + TAG_LEN) as u32;

        // Consume the seq before any I/O: if the write fails part-way, a retry must
        // never seal different data under the same (key, nonce).
        self.send_seq += 1;

        writer.write_all(&[FRAME_DATA]).await?;
        writer.write_all(&len.to_be_bytes()).await?;
        writer.write_all(&seq_be).await?;
        writer.write_all(&nonce_bytes).await?;
        writer.write_all(&buf).await?;
        writer.write_all(tag.as_slice()).await?;
        writer.flush().await?;
        Ok(())
    }

    /// Reads one frame from `reader`, dispatching on the frame type byte.
    pub async fn read_frame(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
    ) -> Result<FrameResult, FrameError> {
        if let Some((expected, received)) = self.gap {
            return Err(FrameError::SequenceGap { expected, received });
        }
        let mut type_buf = [0u8; 1];
        reader.read_exact(&mut type_buf).await?;

        match type_buf[0] {
            FRAME_DATA => {
                let mut len_buf = [0u8; 4];
                reader.read_exact(&mut len_buf).await?;
                let len = u32::from_be_bytes(len_buf) as usize;

                check_data_len(len, self.max_frame_size)?;

                let mut seq_buf = [0u8; SEQ_LEN];
                reader.read_exact(&mut seq_buf).await?;
                let wire_seq = u64::from_be_bytes(seq_buf);

                // Monotonic check: the first frame of an epoch bootstraps recv_seq;
                // afterwards wire_seq must be strictly greater than recv_seq.
                self.check_replay(wire_seq)?;

                let mut nonce_bytes = [0u8; NONCE_LEN];
                reader.read_exact(&mut nonce_bytes).await?;

                // len includes the tag: read ciphertext+tag in one go
                let mut ct_and_tag = vec![0u8; len];
                reader.read_exact(&mut ct_and_tag).await?;

                // The nonce is never taken on trust: it must equal the one derived from
                // the wire seq and this side's epoch. Checked before any decryption.
                self.check_nonce(&nonce_bytes, wire_seq)?;

                let (ct, tag_bytes) = ct_and_tag.split_at(len - TAG_LEN);
                let tag = Tag::from_slice(tag_bytes);
                let mut plaintext_buf = ct.to_vec();

                let nonce = Nonce::from_slice(&nonce_bytes);
                self.recv_cipher
                    .decrypt_in_place_detached(
                        nonce,
                        &frame_aad(FRAME_DATA, wire_seq),
                        &mut plaintext_buf,
                        tag,
                    )
                    .map_err(|_| FrameError::AeadFailure)?;

                // Update recv_seq only after a successful decrypt (v2: exact next).
                self.accept_seq(wire_seq)?;

                Ok(FrameResult::Data(plaintext_buf))
            }

            FRAME_KEY_ROTATE if matches!(self.ratchet, Ratchet::V2(_)) => {
                let mut nonce_bytes = [0u8; NONCE_LEN];
                reader.read_exact(&mut nonce_bytes).await?;
                let mut salt = [0u8; ROTATION_NONCE_LEN];
                let mut tag_bytes = [0u8; TAG_LEN];
                reader.read_exact(&mut salt).await?;
                reader.read_exact(&mut tag_bytes).await?;
                let mut seq_buf = [0u8; SEQ_LEN];
                seq_buf.copy_from_slice(&nonce_bytes[..SEQ_LEN]);
                let wire_seq = u64::from_be_bytes(seq_buf);
                self.check_replay(wire_seq)?;
                self.check_nonce(&nonce_bytes, wire_seq)?;
                self.recv_cipher
                    .decrypt_in_place_detached(
                        Nonce::from_slice(&nonce_bytes),
                        &frame_aad(FRAME_KEY_ROTATE, wire_seq),
                        &mut salt,
                        Tag::from_slice(&tag_bytes),
                    )
                    .map_err(|_| FrameError::AeadFailure)?;
                self.accept_seq(wire_seq)?;
                // The peer re-keyed its direction: re-key our receive side only.
                let recv_c2s = self.role == ChannelRole::Server;
                let next = ratchet(self.ratchet, &self.recv_key, &salt, recv_c2s);
                self.recv_cipher = Aes256Gcm::new((&*next).into());
                self.recv_key = next;
                self.recv_seq = 0;
                self.recv_initialized = false;
                self.recv_epoch = self.recv_epoch.wrapping_add(1);
                Ok(FrameResult::KeyRotate(salt))
            }

            FRAME_KEY_ROTATE => {
                // Read: [12B GCM nonce][32B encrypted rotation nonce + 16B tag]
                let mut gcm_nonce_bytes = [0u8; NONCE_LEN];
                reader.read_exact(&mut gcm_nonce_bytes).await?;

                let mut ct_and_tag = [0u8; ROTATION_NONCE_LEN + TAG_LEN];
                reader.read_exact(&mut ct_and_tag).await?;

                let (ct, tag_bytes) = ct_and_tag.split_at(ROTATION_NONCE_LEN);
                let tag = Tag::from_slice(tag_bytes);
                let mut rotation_nonce = [0u8; ROTATION_NONCE_LEN];
                rotation_nonce.copy_from_slice(ct);

                let aad = frame_aad(FRAME_KEY_ROTATE, self.key_rotate_recv_seq);
                let gcm_nonce = Nonce::from_slice(&gcm_nonce_bytes);
                self.recv_cipher
                    .decrypt_in_place_detached(gcm_nonce, &aad, &mut rotation_nonce, tag)
                    .map_err(|_| FrameError::AeadFailure)?;

                self.key_rotate_recv_seq += 1;
                Ok(FrameResult::KeyRotate(rotation_nonce))
            }

            other => Err(FrameError::Invalid(format!(
                "unknown frame type: {other:#04x}"
            ))),
        }
    }

    /// Writes an encrypted KEY_ROTATE frame to `writer`.
    /// Layout: [0x02][12B GCM nonce][32B encrypted rotation nonce + 16B GCM tag] = 61 bytes.
    /// The rotation nonce is encrypted under the current send key (AES-256-GCM).
    /// AAD = 0x02 || `key_rotate_send_seq`, preventing replay even if the GCM nonce repeats.
    pub async fn send_key_rotate(
        &mut self,
        writer: &mut (impl AsyncWrite + Unpin),
        nonce: &[u8; ROTATION_NONCE_LEN],
    ) -> anyhow::Result<()> {
        let mut gcm_nonce_bytes = [0u8; NONCE_LEN];
        if let Ratchet::V2(_) = self.ratchet {
            // Sequenced like DATA; the seq is consumed before any I/O.
            gcm_nonce_bytes = data_nonce(self.send_seq, self.epoch);
            self.send_seq += 1;
        } else {
            OsRng.fill_bytes(&mut gcm_nonce_bytes);
            return self.write_key_rotate(writer, nonce, gcm_nonce_bytes).await;
        }
        self.write_key_rotate(writer, nonce, gcm_nonce_bytes)
            .await?;
        // v2: re-key our send direction only, right after the frame.
        let send_c2s = self.role == ChannelRole::Client;
        let next = ratchet(self.ratchet, &self.send_key, nonce, send_c2s);
        self.send_cipher = Aes256Gcm::new((&*next).into());
        self.send_key = next;
        self.send_seq = 0;
        self.epoch = self.epoch.wrapping_add(1);
        Ok(())
    }

    /// v2: true when the peer rotated its direction more often than this side
    /// rotated its own (send epoch behind receive epoch). Always false for v1.
    pub fn send_epoch_behind(&self) -> bool {
        matches!(self.ratchet, Ratchet::V2(_)) && self.epoch < self.recv_epoch
    }

    /// Seals `nonce` under the send key with the given GCM nonce and writes the frame.
    async fn write_key_rotate(
        &mut self,
        writer: &mut (impl AsyncWrite + Unpin),
        nonce: &[u8; ROTATION_NONCE_LEN],
        gcm_nonce_bytes: [u8; NONCE_LEN],
    ) -> anyhow::Result<()> {
        let gcm_nonce = Nonce::from_slice(&gcm_nonce_bytes);

        let v2 = matches!(self.ratchet, Ratchet::V2(_));
        let counter = if v2 {
            let mut seq = [0u8; SEQ_LEN];
            seq.copy_from_slice(&gcm_nonce_bytes[..SEQ_LEN]);
            u64::from_be_bytes(seq)
        } else {
            self.key_rotate_send_seq
        };
        let aad = frame_aad(FRAME_KEY_ROTATE, counter);
        let mut rotation_nonce = *nonce;
        let tag = self
            .send_cipher
            .encrypt_in_place_detached(gcm_nonce, &aad, &mut rotation_nonce)
            .map_err(|_| anyhow::anyhow!("KEY_ROTATE encrypt failed"))?;

        writer
            .write_all(&[FRAME_KEY_ROTATE])
            .await
            .context("write KEY_ROTATE type")?;
        writer
            .write_all(&gcm_nonce_bytes)
            .await
            .context("write KEY_ROTATE gcm_nonce")?;
        writer
            .write_all(&rotation_nonce)
            .await
            .context("write KEY_ROTATE encrypted nonce")?;
        writer
            .write_all(tag.as_slice())
            .await
            .context("write KEY_ROTATE tag")?;
        writer.flush().await.context("flush KEY_ROTATE")?;

        if !v2 {
            self.key_rotate_send_seq += 1;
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

    /// Records an authenticated seq; v2 requires the exact next one (0 first),
    /// checked only after authentication so a forged header cannot break the channel.
    fn accept_seq(&mut self, wire_seq: u64) -> Result<(), FrameError> {
        if let Ratchet::V2(_) = self.ratchet {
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
        }
        self.recv_seq = wire_seq;
        self.recv_initialized = true;
        Ok(())
    }

    /// Ratchets both direction keys and starts a new epoch.
    ///
    /// `next_c2s = HKDF-SHA256(ikm=c2s, salt=nonce, info="latticeshield-v1-key-rotation-c2s")`
    /// `next_s2c = HKDF-SHA256(ikm=s2c, salt=nonce, info="latticeshield-v1-key-rotation-s2c")`
    ///
    /// The superseded keys are zeroized when `send_key` / `recv_key` are replaced.
    /// DATA counters reset to 0 and the epoch increments; the KEY_ROTATE counters persist.
    ///
    /// v1 only. On a v2 channel this is a no-op: v2 re-keys each direction inside
    /// `send_key_rotate` and `read_frame` (module docs), and re-keying both
    /// directions by hand would desynchronise them.
    pub fn rotate_key(&mut self, nonce: &[u8; 32]) {
        if let Ratchet::V2(_) = self.ratchet {
            return;
        }
        let send_c2s = self.role == ChannelRole::Client;
        let new_send = ratchet(self.ratchet, &self.send_key, nonce, send_c2s);
        let new_recv = ratchet(self.ratchet, &self.recv_key, nonce, !send_c2s);

        self.send_cipher = Aes256Gcm::new((&*new_send).into());
        self.recv_cipher = Aes256Gcm::new((&*new_recv).into());
        // The old keys are zeroized on drop of the replaced Zeroizing values.
        self.send_key = new_send;
        self.recv_key = new_recv;

        self.send_seq = 0;
        self.recv_seq = 0;
        self.recv_initialized = false;
        self.epoch = self.epoch.wrapping_add(1);
        self.recv_epoch = self.epoch;
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const TEST_KEY: [u8; 32] = [0x42u8; 32];
    const TEST_FRAME_SIZE: usize = 64 * 1024;

    /// Client and server channels built from the same session key.
    fn pair(key: &[u8; 32]) -> (EncryptedChannel, EncryptedChannel) {
        (
            EncryptedChannel::new(key, ChannelRole::Client, TEST_FRAME_SIZE),
            EncryptedChannel::new(key, ChannelRole::Server, TEST_FRAME_SIZE),
        )
    }

    /// Every piece of receive-relevant state, to prove a rejected frame changed nothing.
    #[derive(Debug, PartialEq)]
    struct Snapshot {
        send_seq: u64,
        recv_seq: u64,
        recv_initialized: bool,
        key_rotate_send_seq: u64,
        key_rotate_recv_seq: u64,
        epoch: u32,
        send_key: [u8; 32],
        recv_key: [u8; 32],
    }

    fn snapshot(ch: &EncryptedChannel) -> Snapshot {
        Snapshot {
            send_seq: ch.send_seq,
            recv_seq: ch.recv_seq,
            recv_initialized: ch.recv_initialized,
            key_rotate_send_seq: ch.key_rotate_send_seq,
            key_rotate_recv_seq: ch.key_rotate_recv_seq,
            epoch: ch.epoch,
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
            FrameResult::KeyRotate(_) => panic!("expected Data, got KeyRotate"),
        }
    }

    // ── Frame format tests ──────────────────────────────────────────────────

    #[tokio::test]
    async fn data_frame_has_0x01_prefix() {
        let (mut client, _) = pair(&TEST_KEY);
        let buf = write(&mut client, b"hello").await;
        assert_eq!(buf[0], 0x01, "DATA frame must start with 0x01");
    }

    #[tokio::test]
    async fn key_rotate_frame_is_61_bytes_starting_0x02() {
        let (_, mut server) = pair(&TEST_KEY);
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
        let (mut client, mut server) = pair(&TEST_KEY);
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
        let (mut client, mut server) = pair(&TEST_KEY);
        let payload = b"test payload for roundtrip";
        let wire = write(&mut client, payload).await;
        assert_eq!(read_data(&mut server, &wire).await, payload);
        let wire = write(&mut server, payload).await;
        assert_eq!(read_data(&mut client, &wire).await, payload);
    }

    #[tokio::test]
    async fn read_frame_key_rotate_roundtrip() {
        let (mut client, mut server) = pair(&TEST_KEY);
        let rotation_nonce = [0x7Fu8; 32];
        let mut buf = Vec::new();
        server
            .send_key_rotate(&mut buf, &rotation_nonce)
            .await
            .unwrap();
        match client.read_frame(&mut Cursor::new(buf)).await.unwrap() {
            FrameResult::KeyRotate(received) => assert_eq!(received, rotation_nonce),
            FrameResult::Data(_) => panic!("expected KeyRotate, got Data"),
        }
        assert_eq!(client.key_rotate_recv_seq, 1);
    }

    #[tokio::test]
    async fn read_frame_unknown_type_0x00_returns_error() {
        let (mut client, _) = pair(&TEST_KEY);
        let err = client
            .read_frame(&mut Cursor::new(vec![0x00u8]))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown frame type"), "got: {err}");
    }

    // ── complete_frame_len ──────────────────────────────────────────────────

    async fn written_frames() -> Vec<Vec<u8>> {
        let (mut client, _) = pair(&TEST_KEY);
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
        let (mut client, mut server) = pair(&TEST_KEY);
        let mut wire = Vec::new();
        client.write_frame(&mut wire, b"abc").await.unwrap();
        client.send_key_rotate(&mut wire, &[1u8; 32]).await.unwrap();
        client.rotate_key(&[1u8; 32]);
        client.write_frame(&mut wire, b"def").await.unwrap();
        let mut rest = wire.as_slice();
        while let Some(n) = complete_frame_len(rest, TEST_FRAME_SIZE).unwrap() {
            let mut one = &rest[..n];
            if let FrameResult::KeyRotate(nonce) = server.read_frame(&mut one).await.unwrap() {
                server.rotate_key(&nonce);
            }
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
        for t in [0x00u8, 0x03, 0x04, 0x99, 0xff] {
            let err = complete_frame_len(&[t], TEST_FRAME_SIZE).unwrap_err();
            assert!(
                matches!(&err, FrameError::Invalid(m) if *m == format!("unknown frame type: {t:#04x}")),
                "type {t:#04x}: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn read_frame_reserved_type_returns_error() {
        let (mut client, _) = pair(&TEST_KEY);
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
            let mut ch = EncryptedChannel::new(&TEST_KEY, role, TEST_FRAME_SIZE);
            let wire = write(&mut ch, b"reflect me").await;
            let before = snapshot(&ch);
            let err = ch.read_frame(&mut Cursor::new(wire)).await.unwrap_err();
            assert!(matches!(err, FrameError::AeadFailure), "{role:?}: {err:?}");
            assert_eq!(snapshot(&ch), before, "{role:?}: state changed");
        }
    }

    #[tokio::test]
    async fn first_frame_differs_per_direction_and_only_peer_decrypts() {
        let (mut client, mut server) = pair(&TEST_KEY);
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

    #[test]
    fn traffic_keys_differ_from_each_other_and_from_session_key() {
        let (c2s, s2c) = traffic_keys(&TEST_KEY);
        assert_ne!(*c2s, *s2c);
        assert_ne!(*c2s, TEST_KEY);
        assert_ne!(*s2c, TEST_KEY);
        let (client, server) = pair(&TEST_KEY);
        assert_eq!(*client.send_key, *c2s);
        assert_eq!(*client.recv_key, *s2c);
        assert_eq!(*server.send_key, *s2c);
        assert_eq!(*server.recv_key, *c2s);
    }

    #[tokio::test]
    async fn key_rotate_from_wrong_direction_is_rejected() {
        let (mut client, mut server) = pair(&TEST_KEY);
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
        let (client, mut server) = pair(&TEST_KEY);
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
        // A 32-byte DATA payload has exactly the KEY_ROTATE body layout, and its seq (0)
        // equals the receiver's KEY_ROTATE counter (0): only the AAD can tell them apart.
        let (mut client, mut server) = pair(&TEST_KEY);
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
        // KEY_ROTATE whose GCM nonce equals the DATA nonce for seq 0 at epoch 0, so the
        // nonce check passes and only the AAD can tell the frame types apart.
        let (mut client, mut server) = pair(&TEST_KEY);
        let mut kr = Vec::new();
        server
            .write_key_rotate(&mut kr, &[0x77u8; 32], data_nonce(0, 0))
            .await
            .unwrap();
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
        let (mut client, mut server) = pair(&TEST_KEY);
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
        // The peer can still read the retry (seq 1 bootstraps the epoch).
        assert_eq!(read_data(&mut server, &retry).await, b"OTHER plaintext");
    }

    // ── rotate_key tests ────────────────────────────────────────────────────

    #[tokio::test]
    async fn rotate_key_produces_different_ciphertext() {
        let (mut client, mut server) = pair(&TEST_KEY);
        let plaintext = b"same plaintext";
        let before = write(&mut client, plaintext).await;

        let nonce = [0x11u8; 32];
        client.rotate_key(&nonce);
        server.rotate_key(&nonce);

        let after = write(&mut client, plaintext).await;
        assert_ne!(
            before[25..],
            after[25..],
            "rotation must change the ciphertext"
        );
        assert_eq!(read_data(&mut server, &after).await, plaintext);
    }

    #[tokio::test]
    async fn rotate_key_is_deterministic_same_nonce() {
        let (mut client, mut server) = pair(&[0x55u8; 32]);
        let nonce = [0x33u8; 32];
        client.rotate_key(&nonce);
        server.rotate_key(&nonce);
        assert_eq!(*client.send_key, *server.recv_key);
        assert_eq!(*client.recv_key, *server.send_key);

        let wire = write(&mut client, b"deterministic ratchet test").await;
        assert_eq!(
            read_data(&mut server, &wire).await,
            b"deterministic ratchet test"
        );
    }

    #[tokio::test]
    async fn hkdf_ratchet_chain_two_rotations() {
        let (mut client, mut server) = pair(&[0x01u8; 32]);
        let mut prev_keys = vec![*client.send_key, *client.recv_key];

        for (i, nonce) in [[0xAAu8; 32], [0xBBu8; 32]].iter().enumerate() {
            // Frames of the epoch about to end, kept to replay after rotation.
            let old_c = write(&mut client, b"old epoch c2s").await;
            let old_s = write(&mut server, b"old epoch s2c").await;

            server.rotate_key(nonce);
            client.rotate_key(nonce);
            assert_eq!(client.epoch, i as u32 + 1);
            assert_eq!(server.epoch, i as u32 + 1);
            assert!(!prev_keys.contains(&*client.send_key));
            assert!(!prev_keys.contains(&*client.recv_key));
            prev_keys.extend([*client.send_key, *client.recv_key]);

            // Previous-epoch frames are rejected (before any frame of the new epoch
            // bootstraps recv_seq) without touching state.
            for (rx, old) in [(&mut server, &old_c), (&mut client, &old_s)] {
                let before = snapshot(rx);
                let err = rx.read_frame(&mut Cursor::new(old)).await.unwrap_err();
                assert!(
                    matches!(&err, FrameError::Invalid(m) if m.contains("nonce mismatch")),
                    "got: {err:?}"
                );
                assert_eq!(snapshot(rx), before);
            }

            // Both directions interoperate in the new epoch.
            let c = write(&mut client, b"c2s after rotation").await;
            assert_eq!(read_data(&mut server, &c).await, b"c2s after rotation");
            let s = write(&mut server, b"s2c after rotation").await;
            assert_eq!(read_data(&mut client, &s).await, b"s2c after rotation");
        }
    }

    // ── Seq number tests ────────────────────────────────────────────────────

    #[tokio::test]
    async fn seq_increments_monotonically() {
        let (mut channel, _) = pair(&TEST_KEY);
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
        let (mut writer, mut reader) = pair(&TEST_KEY);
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
        let (mut ch, _) = pair(&TEST_KEY);
        let mut buf = Vec::new();
        ch.write_frame(&mut buf, b"a").await.unwrap();
        ch.write_frame(&mut buf, b"b").await.unwrap();
        ch.write_frame(&mut buf, b"c").await.unwrap();
        assert_eq!(ch.send_seq, 3);

        ch.rotate_key(&[0xDEu8; 32]);
        assert_eq!(ch.send_seq, 0, "send_seq must reset to 0 after rotate_key");
        assert_eq!(ch.recv_seq, 0, "recv_seq must reset to 0 after rotate_key");

        let buf2 = write(&mut ch, b"post-rotate").await;
        let seq = u64::from_be_bytes(buf2[1 + 4..1 + 4 + 8].try_into().unwrap());
        assert_eq!(seq, 0, "first frame after rotation must have seq=0");
    }

    #[tokio::test]
    async fn tampered_seq_is_rejected() {
        // Flipping the seq changes both the AAD and the expected nonce: the nonce check
        // rejects it before decryption.
        let (mut writer, mut reader) = pair(&TEST_KEY);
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
        let (mut writer, mut reader) = pair(&TEST_KEY);
        let mut wire = write(&mut writer, b"tamper-me").await;
        wire[5] ^= 0xFF;
        wire[13] ^= 0xFF;
        let err = reader.read_frame(&mut Cursor::new(wire)).await.unwrap_err();
        assert!(matches!(err, FrameError::AeadFailure), "got: {err:?}");
    }

    #[tokio::test]
    async fn key_rotate_replay_is_rejected() {
        let (mut receiver, mut sender) = pair(&TEST_KEY);
        let mut buf = Vec::new();
        sender
            .send_key_rotate(&mut buf, &[0xCCu8; 32])
            .await
            .unwrap();

        receiver.read_frame(&mut Cursor::new(&buf)).await.unwrap();
        // The receiver's AAD is now seq=1, the frame was sealed with seq=0.
        let before = snapshot(&receiver);
        let err = receiver
            .read_frame(&mut Cursor::new(&buf))
            .await
            .unwrap_err();
        assert!(matches!(err, FrameError::AeadFailure), "got: {err:?}");
        assert_eq!(snapshot(&receiver), before);
    }

    #[tokio::test]
    async fn normal_sequential_receive() {
        let (mut chan_a, mut chan_b) = pair(&TEST_KEY);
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
        let (mut writer, mut reader) = pair(&TEST_KEY);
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
