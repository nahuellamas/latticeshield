//! Maneja una sesion PQC con el bridge: handshake protocol v2 + relay
//! bidireccional cifrado.
//!
//! Record layer rules (L57, L68): any read error, write error or cancelled
//! write on the channel ends the session (a fresh handshake is a new one). The
//! client never calls `rotate_key`; when a read reports `KeyRotate` it answers
//! with one `send_key_rotate` if `send_epoch_behind()`. The client does not
//! start rotations on its own.
//!
//! Cancellation: every relay `select!` branch is cancel-safe: plain `read`
//! into a buffer and plain `write` of queued bytes. Records are decrypted from
//! complete buffered bytes; frames for the bridge (`write_frame`,
//! `send_key_rotate`) are sealed into an in-memory queue, whose bytes the write
//! branch sends in order, so a frame is never cut on the wire while the session
//! lives. A sequence number is consumed only for a queued frame, which is sent
//! in full unless the session ends (and the connection with it).
//!
//! Half-close. The relay has the same shape as the bridge's TCP listener
//! (`latticeshield-bridge/src/session.rs`); here the plain side is the user. Each
//! direction ends on its own:
//!   - user EOF: every byte read, then one END for the bridge ("local finished");
//!   - END from the bridge: every byte before it, then the write half of the user
//!     connection is shut ("peer finished"). Any later byte is a protocol error.
//!
//! How a relay ends ([`RelayOutcome`]):
//!   - clean: END sent, END received and delivered;
//!   - truncated (`BridgeError`): the tunnel ended (EOF, also inside a record, or an I/O
//!     error) before the bridge's END. The user gets what was verified and, unless a new
//!     tunnel is tried, a TCP reset. After a retry the stream has a hole: it never ends
//!     with an EOF, and the user's own end is never sent as an END;
//!   - rejected, protocol error: the user connection is reset too;
//!   - idle: one direction had finished and no plain byte moved in either for
//!     `[client].half_close_idle_timeout_secs`: reset, no retry. The bridge has the same
//!     limit and ends the session first ([`IDLE_MARGIN`]); nothing on the wire says so, so
//!     a tunnel that ends when our own limit has passed too is taken for that;
//!   - stalled: nothing new could come, and the user accepted no byte of what was left for
//!     [`DRAIN_STALL_LIMIT`]: reset, no retry, and a warning with the bytes it did not get;
//!   - the user failed: what it had sent still goes to the bridge, then the tunnel is
//!     closed without END, so the bridge sees a truncation;
//!   - the bridge left after its END: its stream was complete, ours is abandoned.
//!
//! The user gets an EOF only after the bridge's END: until then its socket is armed to
//! close with a reset ([`crate::abort`]), also before there is a tunnel and when the
//! session is dropped.
//!
//! A finished direction owes no rotation answer; the other one goes on, rotations
//! included.
//!
//! First bytes after the handshake: an error frame (0x04) whose reason is an
//! authentication failure is a rejected client key (not retried); an end of
//! stream or I/O error is a transport error (retried); any other bytes that are
//! not a valid record are a protocol error that ends the session.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rand_core::{OsRng, RngCore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use latticeshield_crypto::channel::complete_frame_len;
use latticeshield_crypto::handshake_v2::{self, ClientConfig};
use latticeshield_crypto::transport::{self, TransportError};
use latticeshield_crypto::wire::{ErrorFrame, ErrorReason, FrameHeader, MessageType, HEADER_LEN};
use latticeshield_crypto::{EncryptedChannel, FrameError, FrameResult};

use crate::abort;
use crate::config::{ReconnectConfig, ValidClientConfig};
use crate::pool::ConnectionPool;

/// Bound on the whole v2 handshake (M1 to the confirmation record), the same
/// value as the bridge's default `handshake_timeout_secs`.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Size of one `read` from the bridge into the record buffer.
const READ_CHUNK: usize = 16 * 1024;

/// Bound on what is left to do once a side failed or left early.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

/// Once both directions have finished, or the tunnel ended with verified data still queued
/// for the user: how long the receiving side may accept no byte before the session is ended
/// with a reset. The idle setting does not change it. The bridge has the same.
///
/// So long because a slow reader looks like a stalled one: its kernel makes room in large
/// steps. On macOS with default buffers a program that reads 1 KB/s accepts nothing for
/// about 268 s at a time.
pub const DRAIN_STALL_LIMIT: Duration = Duration::from_secs(600);

/// How much longer than its `half_close_idle_timeout_secs` the client waits before it ends
/// an idle half-closed session itself. The user's EOF reaches the client before the bridge,
/// so with equal limits the client would always be first, and the bridge, whose log and
/// counter are what operators watch, would see a cut tunnel instead of an idle session.
const IDLE_MARGIN: Duration = Duration::from_secs(5);

/// How much earlier than on the client the last byte may have moved on the bridge: a reply
/// passes the bridge first, so its clock is ahead by the time the bytes travel.
fn idle_clock_lag(idle_limit: Duration) -> Duration {
    (idle_limit / 10).min(Duration::from_secs(1))
}

// ── Public event type ──────────────────────────────────────────────────────────

/// Events emitted by the reconnect loop. Subscribe via `reconnect_tx`.
#[derive(Debug)]
pub enum ReconnectEvent {
    /// A reconnect attempt succeeded. `attempt` starts at 1 (first retry).
    Reconnected { attempt: u32, peer: SocketAddr },
    /// All retries exhausted or a terminal condition was hit.
    Exhausted { attempts: u32, peer: SocketAddr },
}

// ── Private types ──────────────────────────────────────────────────────────────

/// Typed handshake error. Auth and negotiation failures NEVER retry (REQ-5 / REQ-4/C).
#[derive(Debug)]
enum HandshakeError {
    Auth(anyhow::Error),
    /// No common suite or protocol version: retrying cannot help.
    Negotiation(anyhow::Error),
    Transport(anyhow::Error),
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HandshakeError::Auth(e) => write!(f, "auth: {e}"),
            HandshakeError::Negotiation(e) => write!(f, "negotiation: {e}"),
            HandshakeError::Transport(e) => write!(f, "transport: {e}"),
        }
    }
}

impl std::error::Error for HandshakeError {}

fn classify_reason(reason: ErrorReason) -> HandshakeError {
    let e = anyhow::anyhow!("bridge reported {reason:?}: {reason}");
    match reason {
        ErrorReason::AuthenticationFailed | ErrorReason::ClientAuthRequired => {
            HandshakeError::Auth(e)
        }
        ErrorReason::NoAcceptableSuite => HandshakeError::Negotiation(anyhow::anyhow!(
            "{e}; compare [client].suites on the client with [crypto].allowed_suites on the bridge"
        )),
        ErrorReason::UnsupportedVersion => HandshakeError::Negotiation(e),
        ErrorReason::MalformedMessage | ErrorReason::Unknown(_) => HandshakeError::Transport(e),
    }
}

fn classify(e: TransportError) -> HandshakeError {
    use handshake_v2::HandshakeError as H;
    match e {
        TransportError::PeerReported(reason) => classify_reason(reason),
        TransportError::Handshake(
            h @ (H::ServerAuthenticationFailed
            | H::ConfirmationFailed
            | H::ClientAuthenticationFailed
            | H::ClientAuthUnavailable),
        ) => HandshakeError::Auth(h.into()),
        TransportError::Handshake(
            h @ (H::NoAcceptableSuite | H::SuiteRejected(_) | H::UnsupportedVersion(_)),
        ) => HandshakeError::Negotiation(h.into()),
        e => HandshakeError::Transport(e.into()),
    }
}

/// Outcome of a relay cycle. Drives reconnect vs. exit decision.
#[derive(Debug)]
enum RelayOutcome {
    /// Both directions finished with END.
    Clean,
    /// The bridge finished with END and left before the user did. `queued`: user bytes read
    /// for it and never written.
    BridgeLeft { cause: anyhow::Error, queued: usize },
    /// A side finished, but an earlier tunnel of this user was cut: its stream has a hole.
    CutEarlier,
    /// One direction had finished and no plain byte moved for the idle limit.
    Idle,
    /// The same, ended by the bridge: the tunnel closed when our own limit had passed too.
    IdleEndedByBridge,
    /// User app produced an I/O error (treat as terminal).
    #[allow(dead_code)]
    UserError(anyhow::Error),
    /// The tunnel ended before the bridge's END — eligible for reconnect.
    BridgeError(anyhow::Error),
    /// The bridge rejected the session after the handshake — never retried.
    Rejected(HandshakeError),
    /// The bridge sent bytes that are neither a valid record nor an error frame.
    Protocol(anyhow::Error),
}

// ── do_handshake — sole EncryptedChannel producer ──────────────────────────────

/// Performs the protocol v2 handshake with the bridge within [`HANDSHAKE_TIMEOUT`].
///
/// Every reconnect attempt calls this fresh — new ephemeral key shares (REQ-1).
async fn do_handshake(
    mut bridge: TcpStream,
    handshake: &ClientConfig,
    config: &ValidClientConfig,
    peer: SocketAddr,
) -> Result<(EncryptedChannel, TcpStream), HandshakeError> {
    let result = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        transport::client_handshake(&mut bridge, handshake, &mut OsRng, config.max_frame_size),
    )
    .await;
    let est = match result {
        Err(_) => {
            return Err(HandshakeError::Transport(anyhow::anyhow!(
                "handshake timed out after {}s",
                HANDSHAKE_TIMEOUT.as_secs()
            )))
        }
        Ok(r) => r.map_err(classify)?,
    };
    info!(
        peer = %peer,
        suite = %est.suite,
        "handshake complete: suite {} (0x{:04x})",
        est.suite,
        est.suite.wire_id()
    );
    Ok((est.channel, bridge))
}

// ── run_relay ──────────────────────────────────────────────────────────────────

/// An error frame at the start of `pending` (only valid before the first
/// record: the bridge rejected the client authentication). `Some(Err)` when
/// the frame is complete but invalid.
fn peer_error_frame(pending: &[u8]) -> Option<Result<(usize, ErrorReason), ()>> {
    let header: [u8; HEADER_LEN] = pending.get(..HEADER_LEN)?.try_into().ok()?;
    let Ok(h) = FrameHeader::decode(header) else {
        return Some(Err(()));
    };
    let total = HEADER_LEN + h.body_len;
    let frame = pending.get(..total)?;
    Some(
        ErrorFrame::decode(frame)
            .map(|f| (total, f.reason))
            .map_err(|_| ()),
    )
}

/// Bytes queued for one peer, written with plain (cancel-safe) `write` calls.
#[derive(Default)]
struct Outbox {
    buf: Vec<u8>,
    written: usize,
}

impl Outbox {
    fn pending(&self) -> &[u8] {
        &self.buf[self.written..]
    }

    fn is_empty(&self) -> bool {
        self.written == self.buf.len()
    }

    fn advance(&mut self, n: usize) {
        self.written += n;
        if self.is_empty() {
            self.buf.clear();
            self.written = 0;
        }
    }
}

/// What the relay knows about both directions; [`relay_outcome`] decides from it. "Lost"
/// and "error": a write (or a user read) failed, so nothing more is written there.
#[derive(Default)]
struct RelayState {
    /// An earlier tunnel was cut after it relayed data.
    cut: bool,
    rejection: Option<HandshakeError>,
    protocol_error: Option<anyhow::Error>,
    /// The bridge's END was received.
    end_received: bool,
    /// Everything before the bridge's END is in the user's socket.
    delivered: bool,
    /// The user's EOF was read.
    user_finished: bool,
    /// Our END was written to the tunnel.
    end_written: bool,
    /// The tunnel ended (EOF, a read error, or a frame we could not seal).
    tunnel_end: Option<anyhow::Error>,
    bridge_error: Option<anyhow::Error>,
    user_lost: Option<anyhow::Error>,
    /// The tunnel ended while a half-closed session was idle, by the bridge's idle limit.
    bridge_idle: bool,
    /// User bytes in the queue for the bridge.
    queued: usize,
    /// Our side of the tunnel was closed because the user failed.
    bridge_shut: bool,
    /// What was pending at a close could not be delivered in time.
    expired: bool,
    /// The half-close idle limit passed.
    idle: bool,
}

/// Whether the relay is over and how, in order of precedence.
fn relay_outcome(st: &mut RelayState) -> Option<RelayOutcome> {
    if let Some(e) = st.rejection.take() {
        return Some(RelayOutcome::Rejected(e));
    }
    if let Some(e) = st.protocol_error.take() {
        return Some(RelayOutcome::Protocol(e));
    }
    if st.idle {
        return Some(RelayOutcome::Idle);
    }
    if st.user_lost.is_some() {
        let over = st.tunnel_end.is_some() || (st.bridge_shut && st.end_received) || st.expired;
        return if over {
            st.user_lost.take().map(RelayOutcome::UserError)
        } else {
            None
        };
    }
    if st.cut && (st.user_finished || st.delivered) {
        return Some(RelayOutcome::CutEarlier);
    }
    if st.end_written && st.delivered {
        return Some(RelayOutcome::Clean);
    }
    let tunnel_over = st.tunnel_end.is_some() || st.expired;
    if tunnel_over && (st.delivered || !st.end_received) {
        // A failed write comes first: it is the cause, the end of the reads follows it.
        let cause = st.bridge_error.take().or(st.tunnel_end.take());
        let cause = cause.unwrap_or_else(|| anyhow::anyhow!("the tunnel ended"));
        return Some(if st.end_received {
            RelayOutcome::BridgeLeft {
                cause,
                queued: st.queued,
            }
        } else if st.bridge_idle {
            RelayOutcome::IdleEndedByBridge
        } else {
            RelayOutcome::BridgeError(cause)
        });
    }
    None
}

/// Bidirectional relay between user and bridge using the established encrypted channel.
///
/// Every frame for the bridge is sealed into an in-memory [`Outbox`] first
/// (sealing into a `Vec` cannot fail on I/O), and the socket writes are
/// `select!` branches that only report how many bytes went out, so a record is
/// never cut on the wire and a blocked peer never stops the other direction.
/// Backpressure: no new user data is read while bytes for the bridge are
/// pending, and no new records are decoded (nor bridge bytes read) while about
/// one maximum frame waits for the user, so memory stays bounded per direction.
///
/// `cut`: an earlier tunnel was cut after it relayed data. `relayed` is set once data
/// went either way.
#[allow(clippy::too_many_arguments)]
async fn run_relay(
    channel: &mut EncryptedChannel,
    user: &mut TcpStream,
    mut bridge: TcpStream,
    user_eof: &mut bool,
    cut: bool,
    relayed: &mut bool,
    to_user: &mut Outbox,
    config: &ValidClientConfig,
    drain_stall_limit: Duration,
    peer: SocketAddr,
) -> RelayOutcome {
    let (mut user_r, mut user_w) = user.split();
    let (mut bridge_r, mut bridge_w) = bridge.split();
    let mut user_buf = vec![0u8; config.max_frame_size];
    let mut read_buf = vec![0u8; READ_CHUNK];
    // Bytes read from the bridge that do not form a complete record yet.
    let mut pending: Vec<u8> = Vec::new();
    let mut to_bridge = Outbox::default();
    let mut got_record = false;
    let user_backlog_limit = config.max_frame_size;
    let mut st = RelayState {
        cut,
        ..RelayState::default()
    };
    // Since when a closing session waits without progress. A failed write starts it again:
    // the limit is shorter then, and the other side has all of it.
    let mut drain_since: Option<Instant> = None;
    // Limit for a session with one finished direction, and when a direction finished or
    // the last plain byte was read from or written to the user. Tunnel bytes do not count:
    // a key rotation is not activity.
    let idle_limit = Duration::from_secs(config.half_close_idle_timeout_secs);
    let mut last_progress = Instant::now();

    loop {
        // ── bridge → user: decode complete buffered records ───────────────────
        while !channel.recv_finished() && to_user.pending().len() < user_backlog_limit {
            if !got_record && pending.first() == Some(&MessageType::Error.wire_id()) {
                match peer_error_frame(&pending) {
                    None => break,
                    Some(Ok((_, reason))) => {
                        match classify_reason(reason) {
                            e @ (HandshakeError::Auth(_) | HandshakeError::Negotiation(_)) => {
                                warn!(peer = %peer, "bridge rejected the session: {e}");
                                st.rejection = Some(e);
                            }
                            e => {
                                warn!(peer = %peer, "bridge closed the session: {e}");
                                st.tunnel_end = Some(e.into());
                            }
                        }
                        break;
                    }
                    Some(Err(())) => {
                        warn!(peer = %peer, "protocol error from bridge: invalid error frame");
                        st.protocol_error =
                            Some(anyhow::anyhow!("invalid error frame from bridge"));
                        break;
                    }
                }
            }
            let n = match complete_frame_len(&pending, config.max_frame_size) {
                Ok(Some(n)) => n,
                Ok(None) => break,
                Err(e) => {
                    warn!(peer = %peer, "protocol error from bridge: {e}");
                    st.protocol_error = Some(e.into());
                    break;
                }
            };
            let result = channel.read_frame(&mut &pending[..n]).await;
            pending.drain(..n);
            got_record |= result.is_ok();
            match result {
                Ok(FrameResult::Data(data)) => {
                    *relayed |= !data.is_empty();
                    if st.user_lost.is_none() {
                        to_user.buf.extend_from_slice(&data);
                    }
                }
                Ok(FrameResult::KeyRotate(_)) => {
                    // The receive direction is already re-keyed; answer once. Not after
                    // our write half was shut: nothing may be written to the bridge then.
                    if channel.send_epoch_behind() && !st.bridge_shut {
                        let mut salt = [0u8; 32];
                        OsRng.fill_bytes(&mut salt);
                        if let Err(e) = channel.send_key_rotate(&mut to_bridge.buf, &salt).await {
                            warn!(peer = %peer, "key rotation to bridge failed: {e}");
                            st.tunnel_end = Some(e);
                            break;
                        }
                    }
                }
                Ok(FrameResult::End) => {
                    debug!(peer = %peer, "the bridge finished its direction (END)");
                    last_progress = Instant::now();
                }
                Err(e) => {
                    warn!(peer = %peer, "protocol error from bridge: {e}");
                    st.protocol_error = Some(e.into());
                    break;
                }
            }
        }
        if channel.recv_finished() && !pending.is_empty() {
            let e = FrameError::RecvFinished;
            warn!(peer = %peer, "protocol error from bridge: {e}");
            st.protocol_error = Some(e.into());
        }

        // ── closing ───────────────────────────────────────────────────────────
        st.end_received = channel.recv_finished();
        st.user_finished = *user_eof;
        // Nothing is written once the tunnel ended, so an empty queue means that our END went
        // out before: the bridge closes as soon as it has it, maybe while the user reads.
        st.end_written = channel.send_finished() && to_bridge.is_empty();
        let both_finished = channel.send_finished() && st.end_received;
        let delivered = st.end_received && to_user.is_empty() && st.user_lost.is_none();
        if delivered && !st.delivered && !st.cut && st.protocol_error.is_none() {
            // The bridge's END: the only way to an EOF for the user.
            // In this order: macOS refuses the option once both halves are shut.
            let _ = abort::disarm(user_w.as_ref());
            let _ = user_w.shutdown().await;
        }
        st.delivered |= delivered;
        if st.user_lost.is_some() && *user_eof && to_bridge.is_empty() && !st.bridge_shut {
            // The bridge reads what the user sent and then the end of the tunnel. Its
            // records are still read (and dropped) until it closes: closing with unread
            // bytes would reset the connection and lose that data.
            st.bridge_shut = true;
            let _ = bridge_w.shutdown().await;
        }
        if let Some(outcome) = relay_outcome(&mut st) {
            return outcome;
        }
        // Nothing new can come: what is queued has a limit without progress, whatever the
        // idle limit is.
        let closing = both_finished
            || st.tunnel_end.is_some()
            || st.bridge_error.is_some()
            || st.user_lost.is_some();
        if closing && drain_since.is_none() {
            drain_since = Some(Instant::now());
        }
        // Long while a receiver that works may be slow to take what completes its stream;
        // short after a failure, when only the end of the other side is waited for.
        let drain_limit = if !to_user.is_empty()
            || (both_finished && st.user_lost.is_none() && st.bridge_error.is_none())
        {
            drain_stall_limit
        } else {
            FLUSH_TIMEOUT
        };
        let one_finished = channel.send_finished() || st.end_received;
        let idle = one_finished && !closing && !idle_limit.is_zero();

        let tunnel_open = st.tunnel_end.is_none();
        let read_user = !*user_eof && to_bridge.is_empty() && tunnel_open;
        let write_bridge = !to_bridge.is_empty() && st.bridge_error.is_none() && tunnel_open;
        let read_bridge = tunnel_open && to_user.pending().len() < user_backlog_limit;

        // Every branch future is cancel-safe: `read` and `write` either complete
        // with a count or transfer nothing. Socket writes never happen in a body.
        tokio::select! {
            result = user_r.read(&mut user_buf), if read_user => {
                match result {
                    Ok(0) => {
                        *user_eof = true;
                        last_progress = Instant::now();
                        // After a failed write an EOF proves nothing: the error was already
                        // reported there, so the stream is not known to be complete. Nor is
                        // it when an earlier tunnel was cut: this one has only its tail.
                        if st.user_lost.is_none() && !st.cut {
                            if let Err(e) = channel.seal_end(&mut to_bridge.buf) {
                                warn!(peer = %peer, "seal END for bridge failed: {e}");
                                st.tunnel_end = Some(e.into());
                            }
                        }
                    }
                    Ok(n) => {
                        *relayed = true;
                        last_progress = Instant::now();
                        st.queued = n;
                        if let Err(e) = channel.write_frame(&mut to_bridge.buf, &user_buf[..n]).await {
                            warn!(peer = %peer, "seal frame for bridge failed: {e}");
                            st.tunnel_end = Some(e.into());
                        }
                    }
                    Err(e) => {
                        warn!(peer = %peer, "read from user failed: {e}");
                        *user_eof = true;
                        st.user_lost = Some(e.into());
                        *to_user = Outbox::default();
                    }
                }
            }

            result = bridge_w.write(to_bridge.pending()), if write_bridge => {
                drain_since = None;
                match result {
                    Ok(n) if n > 0 => {
                        to_bridge.advance(n);
                        if to_bridge.is_empty() {
                            st.queued = 0;
                        }
                    }
                    // What the bridge sent before, its END included, may still be unread.
                    Ok(_) => {
                        warn!(peer = %peer, "write to bridge failed: wrote zero bytes");
                        st.bridge_error = Some(anyhow::anyhow!("write to bridge returned zero"));
                    }
                    Err(e) => {
                        warn!(peer = %peer, "write frame to bridge failed: {e}");
                        st.bridge_error = Some(anyhow::anyhow!("write to bridge failed: {e}"));
                    }
                }
            }

            result = user_w.write(to_user.pending()), if !to_user.is_empty() => {
                drain_since = None;
                let e = match result {
                    Ok(n) if n > 0 => {
                        to_user.advance(n);
                        last_progress = Instant::now();
                        continue;
                    }
                    Ok(_) => anyhow::anyhow!("wrote zero bytes"),
                    Err(e) => e.into(),
                };
                // What the user sent before may still be unread.
                warn!(peer = %peer, "write to user failed: {e}");
                st.user_lost = Some(e);
                *to_user = Outbox::default();
            }

            result = bridge_r.read(&mut read_buf), if read_bridge => {
                let why = match result {
                    Ok(n) if n > 0 => {
                        pending.extend_from_slice(&read_buf[..n]);
                        continue;
                    }
                    Ok(_) if !pending.is_empty() => {
                        anyhow::anyhow!("bridge closed the connection mid-record")
                    }
                    Ok(_) if got_record => anyhow::anyhow!("bridge closed the connection"),
                    Ok(_) => anyhow::anyhow!("bridge closed the connection before its first record"),
                    Err(e) => e.into(),
                };
                // At the end of a record and with our own limit passed (but for the time the
                // last byte travelled), it is the bridge's idle limit and not a cut.
                let quiet = last_progress.elapsed() + idle_clock_lag(idle_limit);
                st.bridge_idle = one_finished
                    && !st.end_received
                    && pending.is_empty()
                    && !idle_limit.is_zero()
                    && quiet >= idle_limit;
                if st.end_received || st.bridge_idle {
                    debug!(peer = %peer, "the bridge closed the tunnel: {why}");
                } else {
                    warn!(peer = %peer, "read frame from bridge failed: {why}");
                }
                st.tunnel_end = Some(why);
            }

            _ = tokio::time::sleep_until(drain_since.unwrap_or_else(Instant::now) + drain_limit),
                if drain_since.is_some() =>
            {
                st.expired = true;
                if to_user.is_empty() {
                    warn!(peer = %peer, "closing: what was pending could not be delivered in time");
                } else {
                    warn_user_stalled(to_user, drain_limit, peer);
                    st.user_lost = Some(anyhow::anyhow!("the user accepts no data"));
                }
            }

            _ = tokio::time::sleep_until(last_progress + idle_limit + IDLE_MARGIN), if idle => {
                st.idle = true;
            }
        }
    }
}

/// A user that accepted nothing for the stall limit loses what is in `to_user`.
fn warn_user_stalled(to_user: &Outbox, limit: Duration, peer: SocketAddr) {
    let undelivered = to_user.pending().len();
    let secs = limit.as_secs();
    warn!(peer = %peer, undelivered, "the user accepted no data for {secs}s: closing its connection with a reset, these bytes were not delivered");
}

// ── backoff ────────────────────────────────────────────────────────────────────

fn backoff(attempt: u32, cfg: &ReconnectConfig) -> Duration {
    let raw = cfg.base_delay_ms.saturating_mul(1u64 << attempt.min(20));
    let capped = raw.min(cfg.max_delay_ms);
    let jitter_span = (capped / 5).max(1);
    // ±20% jitter: random in [0, jitter_span*2]
    let jitter = OsRng.next_u32() as u64 % (jitter_span * 2 + 1);
    // capped + jitter - jitter_span can underflow if jitter_span > capped
    let ms = (capped as i64 + jitter as i64 - jitter_span as i64).max(1) as u64;
    Duration::from_millis(ms)
}

// ── handle — public entry point ────────────────────────────────────────────────

/// Maneja una conexion de usuario: realiza el handshake PQC v2 con el bridge
/// y luego relay bidireccional cifrado. Soporta reconexion transparente
/// cuando `config.reconnect.max_retries > 0`.
///
/// - `handshake`: configuracion validada al arrancar
///   (`identity::load_handshake_config`); `config.client_sk_path` indica si
///   lleva clave de cliente.
/// - `pool`: pool de conexiones TCP pre-abiertas al bridge.
/// - `reconnect_tx`: canal de eventos de reconexion (opcional).
///
/// INVARIANTE: errores de autenticacion o negociacion fallan inmediatamente sin reintentos.
pub async fn handle(
    user: TcpStream,
    peer: SocketAddr,
    config: ValidClientConfig,
    handshake: Arc<ClientConfig>,
    pool: Arc<ConnectionPool>,
    reconnect_tx: Option<Arc<mpsc::Sender<ReconnectEvent>>>,
) -> anyhow::Result<()> {
    let limit = DRAIN_STALL_LIMIT;
    handle_with_drain_stall_limit(user, peer, config, handshake, pool, reconnect_tx, limit).await
}

/// [`handle`] with another limit than [`DRAIN_STALL_LIMIT`], for tests.
pub async fn handle_with_drain_stall_limit(
    mut user: TcpStream,
    peer: SocketAddr,
    config: ValidClientConfig,
    handshake: Arc<ClientConfig>,
    pool: Arc<ConnectionPool>,
    reconnect_tx: Option<Arc<mpsc::Sender<ReconnectEvent>>>,
    drain_stall_limit: Duration,
) -> anyhow::Result<()> {
    // Until the bridge's END, however this session ends the user gets a reset.
    if let Err(e) = abort::arm(&user) {
        debug!(peer = %peer, "could not prepare the abort of the user connection: {e}");
    }
    // The user-side stream is preserved across bridge reconnects.
    let mut user_eof = false;
    // Data went through a tunnel that was cut afterwards: the user's stream has a hole.
    let (mut relayed, mut cut) = (false, false);
    let mut attempt: u32 = 0;
    let max = config.reconnect.max_retries;

    loop {
        // ── Acquire bridge connection from pool ──────────────────────────────
        let bridge = match pool.acquire().await {
            Ok(s) => s,
            Err(e) => {
                warn!(peer = %peer, bridge = %config.bridge_addr, "pool.acquire failed: {e}");
                if attempt < max {
                    tokio::time::sleep(backoff(attempt, &config.reconnect)).await;
                    attempt += 1;
                    continue;
                }
                if max > 0 {
                    if let Some(tx) = &reconnect_tx {
                        let _ = tx
                            .send(ReconnectEvent::Exhausted {
                                attempts: attempt,
                                peer,
                            })
                            .await;
                    }
                }
                abort_user(&user, peer).await;
                return Ok(());
            }
        };

        // ── Full PQC handshake — fresh ephemerals every time ─────────────────
        let (mut channel, bridge) = match do_handshake(bridge, &handshake, &config, peer).await {
            Ok(t) => t,
            Err(e @ (HandshakeError::Auth(_) | HandshakeError::Negotiation(_))) => {
                // Auth / negotiation failure: NEVER retry (REQ-5 / REQ-4/C).
                warn!(peer = %peer, "handshake rejected — no retry: {e}");
                abort_user(&user, peer).await;
                return Ok(());
            }
            Err(HandshakeError::Transport(e)) => {
                warn!(peer = %peer, "handshake transport error: {e}");
                if attempt < max {
                    tokio::time::sleep(backoff(attempt, &config.reconnect)).await;
                    attempt += 1;
                    continue;
                }
                if max > 0 {
                    if let Some(tx) = &reconnect_tx {
                        let _ = tx
                            .send(ReconnectEvent::Exhausted {
                                attempts: attempt,
                                peer,
                            })
                            .await;
                    }
                }
                abort_user(&user, peer).await;
                return Ok(());
            }
        };

        // ── Emit Reconnected event on any attempt after the first ────────────
        if attempt > 0 {
            if let Some(tx) = &reconnect_tx {
                let _ = tx.send(ReconnectEvent::Reconnected { attempt, peer }).await;
            }
        }

        // ── Bidirectional relay ──────────────────────────────────────────────
        let mut to_user = Outbox::default();
        let outcome = run_relay(
            &mut channel,
            &mut user,
            bridge,
            &mut user_eof,
            cut,
            &mut relayed,
            &mut to_user,
            &config,
            drain_stall_limit,
            peer,
        )
        .await;
        if !matches!(outcome, RelayOutcome::UserError(_) | RelayOutcome::Idle) {
            // Records already decoded still reach the user, unless it does not take them.
            while !to_user.is_empty() {
                let write = user.write(to_user.pending());
                match tokio::time::timeout(drain_stall_limit, write).await {
                    Ok(Ok(n)) if n > 0 => to_user.advance(n),
                    Ok(_) => break,
                    Err(_) => {
                        warn_user_stalled(&to_user, drain_stall_limit, peer);
                        break;
                    }
                }
            }
        }
        // A user that did not take these in time has no more time for the kernel's queue:
        // the connection is armed, and closes with a reset at once.
        let user_takes_data = to_user.is_empty() && !matches!(outcome, RelayOutcome::UserError(_));
        match outcome {
            RelayOutcome::Clean => {
                info!(peer = %peer, "session ended cleanly for {peer}: both directions finished with END");
                return Ok(());
            }
            RelayOutcome::BridgeLeft { cause, queued } => {
                warn!(peer = %peer, "bridge left after its END and before the user finished: {cause}");
                // Closing with unread user bytes would reset the connection and lose the
                // end of the reply: drop them until the user closes, bounded in time.
                let mut discarded = queued;
                let _ = tokio::time::timeout(FLUSH_TIMEOUT, async {
                    let mut buf = vec![0u8; READ_CHUNK];
                    while let Ok(n @ 1..) = user.read(&mut buf).await {
                        discarded += n;
                    }
                })
                .await;
                if discarded > 0 {
                    warn!(peer = %peer, discarded, "bytes of the user were discarded: the bridge left before they were sent");
                }
                info!(peer = %peer, "session ended for {peer}");
                return Ok(());
            }
            RelayOutcome::CutEarlier => {
                warn!(peer = %peer, "session closed with a reset: an earlier tunnel was truncated");
                abort_user(&user, peer).await;
                return Ok(());
            }
            RelayOutcome::Idle => {
                let secs = config.half_close_idle_timeout_secs + IDLE_MARGIN.as_secs();
                warn!(peer = %peer, "half-closed session idle: no data in {secs}s, closing it with a reset");
                abort_user(&user, peer).await;
                return Ok(());
            }
            RelayOutcome::IdleEndedByBridge => {
                let secs = config.half_close_idle_timeout_secs;
                info!(peer = %peer, "the tunnel closed after the idle limit (no data in {secs}s), assuming that the bridge ended the idle half-closed session: closing the user connection with a reset");
                if user_takes_data {
                    abort_user(&user, peer).await;
                }
                return Ok(());
            }
            RelayOutcome::UserError(_) => {
                info!(peer = %peer, "session ended for {peer}");
                return Ok(());
            }
            RelayOutcome::Rejected(e) => {
                warn!(peer = %peer, "session rejected — no retry: {e}");
                abort_user(&user, peer).await;
                return Ok(());
            }
            RelayOutcome::Protocol(e) => {
                warn!(peer = %peer, "protocol error — session closed, no retry: {e}");
                if user_takes_data {
                    abort_user(&user, peer).await;
                }
                return Ok(());
            }
            RelayOutcome::BridgeError(e) => {
                warn!(peer = %peer, "tunnel truncated: it ended before the bridge's END: {e}");
                cut = relayed;
                if user_eof || attempt >= max || !user_takes_data {
                    if attempt >= max && max > 0 {
                        if let Some(tx) = &reconnect_tx {
                            let _ = tx
                                .send(ReconnectEvent::Exhausted {
                                    attempts: attempt,
                                    peer,
                                })
                                .await;
                        }
                    }
                    if user_takes_data {
                        abort_user(&user, peer).await;
                    }
                    info!(peer = %peer, "session ended for {peer}");
                    return Ok(());
                }
                warn!(
                    peer = %peer,
                    "bridge dropped: {e} — reconnecting (attempt {})",
                    attempt + 1
                );
                tokio::time::sleep(backoff(attempt, &config.reconnect)).await;
                attempt += 1;
                // continue loop → fresh pool.acquire() + do_handshake()
            }
        }
    }
}

/// Resets the user connection (when the caller drops it) after the user has every byte
/// already written to it: an EOF would tell the user's program that the stream is complete.
async fn abort_user(user: &TcpStream, peer: SocketAddr) {
    if let Err(e) = abort::reset(user).await {
        debug!(peer = %peer, "could not abort the user connection: {e}");
    }
}

// ── Tests ──────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    use latticeshield_crypto::handshake_v2::ServerConfig;
    use latticeshield_crypto::sig::{self, SigningKey};
    use latticeshield_crypto::suite::{SignatureAlgorithm, SuiteId};

    use crate::config::{PoolConfig, ReconnectConfig, ValidClientConfig};

    const LIMIT: Duration = Duration::from_secs(20);

    /// The outcome of a relay in which `change` happened, as `{:?}`.
    fn decide(change: impl FnOnce(&mut RelayState)) -> Option<String> {
        let mut st = RelayState::default();
        change(&mut st);
        relay_outcome(&mut st).map(|o| format!("{o:?}"))
    }

    #[test]
    fn relay_outcome_follows_the_state_of_both_directions() {
        let is = |s: &str| Some(s.to_string());
        let e = |m: &'static str| Some(anyhow::anyhow!(m));
        let peer_finished = |s: &mut RelayState| (s.end_received, s.delivered) = (true, true);
        let user_finished = |s: &mut RelayState| (s.user_finished, s.end_written) = (true, true);
        assert_eq!(decide(|_| ()), None);
        assert_eq!(decide(peer_finished), None);
        assert_eq!(decide(user_finished), None);
        let both = |s: &mut RelayState| {
            peer_finished(s);
            user_finished(s);
        };
        assert_eq!(decide(both), is("Clean"));
        // The tunnel ended: before the bridge's END, with the END but before the user had
        // everything, and after it.
        assert_eq!(decide(|s| s.tunnel_end = e("cut")), is("BridgeError(cut)"));
        let undelivered = |s: &mut RelayState| {
            s.end_received = true;
            s.tunnel_end = e("cut");
        };
        assert_eq!(decide(undelivered), None);
        let left = |s: &mut RelayState| {
            peer_finished(s);
            s.tunnel_end = e("cut");
        };
        assert_eq!(decide(left), is("BridgeLeft { cause: cut, queued: 0 }"));
        // The bridge's idle limit is not a cut.
        let idle = |s: &mut RelayState| {
            s.tunnel_end = e("cut");
            s.bridge_idle = true;
        };
        assert_eq!(decide(idle), is("IdleEndedByBridge"));
        // A stream with a hole never ends as a complete one, on either side.
        let cut_and_peer_finished = |s: &mut RelayState| {
            both(s);
            s.cut = true;
        };
        assert_eq!(decide(cut_and_peer_finished), is("CutEarlier"));
        let cut_and_user_finished = |s: &mut RelayState| (s.cut, s.user_finished) = (true, true);
        assert_eq!(decide(cut_and_user_finished), is("CutEarlier"));
    }

    #[test]
    fn relay_outcome_names_the_first_cause() {
        let is = |s: &str| Some(s.to_string());
        let e = |m: &'static str| Some(anyhow::anyhow!(m));
        // A failed write is the cause of what the reads see afterwards.
        assert_eq!(decide(|s| s.bridge_error = e("write")), None);
        let write_then_end = |s: &mut RelayState| {
            s.bridge_error = e("write");
            s.tunnel_end = e("cut");
        };
        assert_eq!(decide(write_then_end), is("BridgeError(write)"));
        let user_failed = |s: &mut RelayState| {
            write_then_end(s);
            s.user_lost = e("user");
        };
        assert_eq!(decide(|s| s.user_lost = e("user")), None);
        assert_eq!(decide(user_failed), is("UserError(user)"));
        let idle = |s: &mut RelayState| {
            user_failed(s);
            s.idle = true;
        };
        assert_eq!(decide(idle), is("Idle"));
        let broken = |s: &mut RelayState| {
            idle(s);
            s.protocol_error = e("record");
        };
        assert_eq!(decide(broken), is("Protocol(record)"));
    }

    fn make_config(bridge_addr: SocketAddr) -> ValidClientConfig {
        ValidClientConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            bridge_addr,
            server_vk_path: std::path::PathBuf::from("./keys/server.vk"),
            client_sk_path: None,
            suites: vec![SuiteId::P384MlKem1024],
            max_frame_size: 65536,
            half_close_idle_timeout_secs: 600,
            log_level: "info".to_string(),
            pool: PoolConfig::default(),
            reconnect: ReconnectConfig::default(),
        }
    }

    fn make_pool(bridge_addr: SocketAddr) -> Arc<ConnectionPool> {
        Arc::new(ConnectionPool::new(
            bridge_addr,
            PoolConfig {
                max_size: 1,
                idle_timeout_secs: 30,
                warm_size: 0,
                warm_interval_secs: 5,
            },
        ))
    }

    /// Client handshake config pinned to a fresh ML-DSA-87 key, and that key's signing half.
    fn pinned() -> (Arc<ClientConfig>, SigningKey) {
        let (sk, vk) = sig::generate(SignatureAlgorithm::MlDsa87, &mut OsRng);
        let cfg = ClientConfig::new(vec![SuiteId::P384MlKem1024], vk, None).unwrap();
        (Arc::new(cfg), sk)
    }

    async fn user_pair() -> (TcpStream, TcpStream) {
        let user_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let user_addr = user_listener.local_addr().unwrap();
        let connect_task =
            tokio::spawn(async move { TcpStream::connect(user_addr).await.unwrap() });
        let (server_side, _) = user_listener.accept().await.unwrap();
        (server_side, connect_task.await.unwrap())
    }

    /// Without the bridge's END the user never gets a clean EOF, not even with no data.
    async fn assert_reset(user: &mut TcpStream) {
        let read = tokio::time::timeout(LIMIT, user.read(&mut [0u8; 1])).await;
        let error = read.unwrap().unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn bridge_connect_refused_closes_session() {
        let (hs, _sk) = pinned();

        // Bind a listener to get a valid addr, then drop it so the port is closed.
        let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bridge_addr = bridge_listener.local_addr().unwrap();
        drop(bridge_listener);

        let (user_server_side, mut user_client_side) = user_pair().await;

        let peer: SocketAddr = "127.0.0.1:19999".parse().unwrap();
        let config = make_config(bridge_addr);
        let pool = make_pool(bridge_addr);

        // handle debe retornar Ok(()) — error de sesion, no fatal.
        let result = tokio::time::timeout(
            LIMIT,
            handle(user_server_side, peer, config, hs, pool, None),
        )
        .await
        .unwrap();
        assert!(
            result.is_ok(),
            "handle should return Ok(()) on bridge refused, got: {result:?}"
        );

        assert_reset(&mut user_client_side).await;
    }

    #[tokio::test]
    async fn garbage_server_hello_closes_session() {
        let (hs, _sk) = pinned();

        // Mock bridge: lee M1 y responde con ceros (no es un frame v2 valido).
        let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bridge_addr = bridge_listener.local_addr().unwrap();

        let mock = tokio::spawn(async move {
            if let Ok((mut stream, _)) = bridge_listener.accept().await {
                let _ = transport::read_handshake_frame(&mut stream).await;
                let _ = stream.write_all(&[0u8; 64]).await;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });

        let (user_server_side, mut user_client_side) = user_pair().await;
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let config = make_config(bridge_addr);
        let pool = make_pool(bridge_addr);

        let result = tokio::time::timeout(
            LIMIT,
            handle(user_server_side, peer, config, hs, pool, None),
        )
        .await
        .unwrap();
        assert!(result.is_ok(), "got: {result:?}");
        assert_reset(&mut user_client_side).await;
        mock.abort();
    }

    #[tokio::test]
    async fn handle_retries_on_stale_connection() {
        let (hs, _sk) = pinned();

        // El mock bridge acepta la conexion y cierra inmediatamente (simula EOF).
        let real_bridge = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let real_addr = real_bridge.local_addr().unwrap();
        let mock = tokio::spawn(async move {
            if let Ok((stream, _)) = real_bridge.accept().await {
                drop(stream);
            }
        });

        let (user_server_side, _user_client_side) = user_pair().await;
        let peer: SocketAddr = "127.0.0.1:22222".parse().unwrap();
        let config = make_config(real_addr);
        let pool = make_pool(real_addr);

        // El bridge cierra sin responder → handshake transport error → handle Ok(())
        let result = tokio::time::timeout(
            LIMIT,
            handle(user_server_side, peer, config, hs, pool, None),
        )
        .await
        .unwrap();
        assert!(
            result.is_ok(),
            "handle should return Ok(()) when bridge closes early, got: {result:?}"
        );
        mock.abort();
    }

    #[tokio::test]
    async fn test_reconnect_exhausts_max_retries() {
        let (hs, _sk) = pinned();

        // Puerto cerrado — acquire fallara.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let (user_server_side, mut user_client_side) = user_pair().await;
        let peer: SocketAddr = "127.0.0.1:33333".parse().unwrap();
        let config = make_config(closed_addr);
        let pool = make_pool(closed_addr);

        // acquire falla → Ok(()) con user recibiendo un reset.
        let result = tokio::time::timeout(
            LIMIT,
            handle(user_server_side, peer, config, hs, pool, None),
        )
        .await
        .unwrap();
        assert!(
            result.is_ok(),
            "handle should return Ok(()) after acquire fails, got: {result:?}"
        );

        assert_reset(&mut user_client_side).await;
    }

    #[tokio::test]
    async fn test_auth_failure_does_not_retry() {
        let (hs, _pinned_sk) = pinned();
        // The bridge signs with another ML-DSA-87 key than the pinned one.
        let (other_sk, _) = sig::generate(SignatureAlgorithm::MlDsa87, &mut OsRng);
        let server =
            Arc::new(ServerConfig::new(vec![SuiteId::P384MlKem1024], other_sk, None).unwrap());

        let bridge_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bridge_addr = bridge_listener.local_addr().unwrap();

        let accept_count = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let accept_count_clone = accept_count.clone();

        let mock = tokio::spawn(async move {
            while let Ok((mut stream, _)) = bridge_listener.accept().await {
                accept_count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = transport::server_handshake(&mut stream, &server, &mut OsRng, 65536).await;
            }
        });

        let (user_server_side, _user_client_side) = user_pair().await;
        let peer: SocketAddr = "127.0.0.1:44444".parse().unwrap();
        let mut config = make_config(bridge_addr);
        config.reconnect = ReconnectConfig {
            max_retries: 3,
            base_delay_ms: 10,
            max_delay_ms: 50,
        };
        let pool = make_pool(bridge_addr);

        let result = tokio::time::timeout(
            LIMIT,
            handle(user_server_side, peer, config, hs, pool, None),
        )
        .await
        .unwrap();
        assert!(
            result.is_ok(),
            "handle should return Ok(()) on auth failure, got: {result:?}"
        );

        // Solo debe haber 1 conexion al bridge — no reintentos por auth failure.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let count = accept_count.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            count, 1,
            "bridge should only be connected once (no retry on auth failure), got: {count}"
        );
        mock.abort();
    }
}
