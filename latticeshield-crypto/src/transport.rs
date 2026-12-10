//! Protocol v2 handshake over a byte stream (T4.3a, L54).
//!
//! Generic over any `AsyncRead + AsyncWrite + Unpin` stream (TCP, WebSocket
//! adapter, in-memory pipe). No timeouts inside: callers wrap the calls.
//!
//! Frames: [`read_handshake_frame`] reads the 5-byte header, checks it with
//! `wire::FrameHeader::decode` (known type, body within that type's limit) and only
//! then reads exactly the announced body, so it never allocates or waits for more
//! than the limit.
//!
//! Errors: on a local failure that has a reason for the peer
//! (`HandshakeError::error_frame`), the driver sends that error frame before
//! returning; a failed write while reporting is ignored so the original error is
//! returned. A received error frame is [`TransportError::PeerReported`]. Once a
//! session exists no error frame is ever sent.
//!
//! Key confirmation: after its handshake succeeds the client writes one empty DATA
//! record on the new channel (c2s sequence 0) before returning, in every mode.
//! The server returns only after that record authenticates; anything else (a
//! non-empty or KEY_ROTATE record, a later sequence, bytes that do not decrypt)
//! fails with `HandshakeError::ClientAuthenticationFailed` and no channel. An error
//! frame in its place is the peer-reported error. So a server never acts on a
//! session before the client proved it holds the keys. The confirmation position
//! accepts only an error frame or the 5-byte header of an empty DATA record
//! (`01 00000010`); any other header is refused before its body is read.
//!
//! What a client sees after it returned: when the server rejects its ClientAuth
//! (M3), the server sends the error frame `04 00000001 04` (then the caller closes), so the
//! client's next `EncryptedChannel::read_frame` fails with
//! `FrameError::Invalid("unknown frame type: 0x04")`. When the server rejects the
//! confirmation record it sends nothing (a session exists); once the caller closes, the next
//! read fails with `FrameError::Io` (`UnexpectedEof`).

use rand_core::CryptoRngCore;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::channel::{ChannelRole, EncryptedChannel, FrameError, FrameResult};
use crate::handshake_v2::{
    server_respond, ClientConfig, ClientHandshake, HandshakeError, ServerConfig, ServerNext,
    Session,
};
use crate::sig::VerifyingKey;
use crate::suite::SuiteId;
use crate::wire::{ErrorFrame, ErrorReason, FrameHeader, MessageType, HEADER_LEN};

/// Header of the empty DATA record (`0x01`, length = the 16-byte tag).
const EMPTY_RECORD_HEADER: [u8; HEADER_LEN] = [0x01, 0, 0, 0, 16];

/// Handshake failure over a stream. Messages carry no key material.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("I/O error during the handshake: {0}")]
    Io(#[from] std::io::Error),
    /// Local failure; `HandshakeError::error_reason` is what the peer was told.
    #[error("handshake failed: {0}")]
    Handshake(HandshakeError),
    #[error("peer reported {0:?}")]
    PeerReported(ErrorReason),
}

impl From<HandshakeError> for TransportError {
    fn from(e: HandshakeError) -> Self {
        match e {
            HandshakeError::PeerReported(r) => Self::PeerReported(r),
            e => Self::Handshake(e),
        }
    }
}

/// A completed handshake: the v2 record channel and the session facts.
pub struct Established {
    pub channel: EncryptedChannel,
    pub suite: SuiteId,
    pub role: ChannelRole,
    /// The server key on the client; the accepted client key on the server, or
    /// `None` without client authentication.
    pub peer_key: Option<VerifyingKey>,
    /// SHA-384 fingerprint of `peer_key` (`keyfile::fingerprint`).
    pub peer_fingerprint: Option<String>,
}

impl std::fmt::Debug for Established {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Established({:?}, {:?}, peer {:?})",
            self.suite, self.role, self.peer_fingerprint
        )
    }
}

fn establish(session: Session, max_frame_size: usize) -> Result<Established, TransportError> {
    let (suite, role) = (session.suite(), session.role());
    let peer_key = session.peer_key().cloned();
    let peer_fingerprint = session.peer_fingerprint();
    let (c2s, s2c) = session.into_traffic_keys();
    let channel = EncryptedChannel::new_v2(suite, role, c2s, s2c, max_frame_size)
        .map_err(|_| HandshakeError::Internal)?;
    Ok(Established {
        channel,
        suite,
        role,
        peer_key,
        peer_fingerprint,
    })
}

/// Reads one handshake frame (header and body) of any known type.
pub async fn read_handshake_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<Vec<u8>, TransportError> {
    let mut header = [0u8; HEADER_LEN];
    stream.read_exact(&mut header).await?;
    let h = FrameHeader::decode(header).map_err(HandshakeError::from)?;
    let mut frame = vec![0u8; HEADER_LEN + h.body_len];
    frame[..HEADER_LEN].copy_from_slice(&header);
    stream.read_exact(&mut frame[HEADER_LEN..]).await?;
    Ok(frame)
}

async fn write_flush<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) -> std::io::Result<()> {
    stream.write_all(bytes).await?;
    stream.flush().await
}

/// Sends the error frame for `e`, if any (best effort), and returns `e`.
async fn report<S: AsyncWrite + Unpin>(stream: &mut S, e: TransportError) -> TransportError {
    if let TransportError::Handshake(h) = &e {
        if let Some(frame) = h.error_frame() {
            let _ = write_flush(stream, &frame).await;
        }
    }
    e
}

/// Runs the client side, then sends the key confirmation record.
pub async fn client_handshake<S, R>(
    stream: &mut S,
    config: &ClientConfig,
    rng: &mut R,
    max_frame_size: usize,
) -> Result<Established, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: CryptoRngCore,
{
    let result = async {
        let (hs, m1) = ClientHandshake::start(config, rng)?;
        write_flush(stream, &m1).await?;
        let m2 = read_handshake_frame(stream).await?;
        Ok::<_, TransportError>(hs.finish(&m2, rng)?)
    }
    .await;
    let finished = match result {
        Ok(f) => f,
        Err(e) => return Err(report(stream, e).await),
    };
    if let Some(m3) = &finished.client_auth {
        stream.write_all(m3).await?;
    }
    let mut est = establish(finished.session, max_frame_size)?;
    est.channel
        .write_frame(stream, &[])
        .await
        .map_err(|e| match e {
            FrameError::Io(io) => TransportError::Io(io),
            _ => HandshakeError::Internal.into(),
        })?;
    Ok(est)
}

/// Runs the server side and returns once the client's confirmation record
/// authenticated.
pub async fn server_handshake<S, R>(
    stream: &mut S,
    config: &ServerConfig,
    rng: &mut R,
    max_frame_size: usize,
) -> Result<Established, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: CryptoRngCore,
{
    let result = async {
        let m1 = read_handshake_frame(stream).await?;
        let resp = server_respond(config, &m1, rng)?;
        write_flush(stream, &resp.server_hello).await?;
        Ok::<_, TransportError>(match resp.next {
            ServerNext::Done(session) => session,
            ServerNext::AwaitClientAuth(state) => {
                let m3 = read_handshake_frame(stream).await?;
                state.finish(&m3)?
            }
        })
    }
    .await;
    let session = match result {
        Ok(s) => s,
        Err(e) => return Err(report(stream, e).await),
    };
    let mut est = establish(session, max_frame_size)?;
    // Read 5 bytes first: an error frame from the client takes the record's place,
    // and any other header than an empty DATA record's (type 0x01, length = the tag)
    // is refused before its body is read.
    let mut first = [0u8; HEADER_LEN];
    stream.read_exact(&mut first).await?;
    if first[0] == MessageType::Error.wire_id() {
        let frame = read_handshake_frame(&mut (&first[..]).chain(&mut *stream)).await?;
        let reason = ErrorFrame::decode(&frame)
            .map_err(HandshakeError::from)?
            .reason;
        return Err(TransportError::PeerReported(reason));
    }
    let fail = TransportError::Handshake(HandshakeError::ClientAuthenticationFailed);
    if first != EMPTY_RECORD_HEADER {
        return Err(fail);
    }
    match est
        .channel
        .read_frame(&mut (&first[..]).chain(&mut *stream))
        .await
    {
        Ok(FrameResult::Data(d)) if d.is_empty() => Ok(est),
        Err(FrameError::Io(io)) => Err(TransportError::Io(io)),
        _ => Err(fail),
    }
}
