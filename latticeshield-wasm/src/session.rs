//! Protocol v2 client session for the browser, sans I/O (T4.4b).
//!
//! [`ClientSession`] is plain Rust, so it is tested natively; `lib.rs` wraps it for
//! JavaScript as `WasmClientSession`. It drives `latticeshield-crypto` and makes the
//! same decisions, in the same order, as the native client (`transport::client_handshake`
//! and the relay of `latticeshield-client`), with two differences: it has no client key,
//! so a bridge that requires one fails the session, and it never sends an error frame,
//! because a failed session sends nothing more.
//!
//! The caller sends the ClientHello from [`ClientSession::start`], hands every byte that
//! arrives, however it is fragmented, to [`ClientSession::push`], and sends what `push`
//! and [`ClientSession::seal`] return, in the order they returned it: each record
//! consumes a sequence number, so a record left out makes the bridge refuse the next.
//!
//! A failure ends the session: its keys are dropped (the crypto types wipe them) and
//! every later call fails with `session_dead`. `push` reports it as the last event of its
//! list, so what was verified before the failure is still delivered, as the native client
//! does; nothing after it is processed. Calling `seal` before the session is established
//! is a caller mistake, not a failure: it is refused and the session goes on.

use latticeshield_crypto::channel::complete_frame_len;
use latticeshield_crypto::handshake_v2::{ClientConfig, ClientHandshake, HandshakeError};
use latticeshield_crypto::keyfile::{decode_verifying_key, KeyFileError};
use latticeshield_crypto::suite::suites_for_algorithm;
use latticeshield_crypto::wire::{
    ErrorFrame, ErrorReason, FrameHeader, MessageType, WireError, HEADER_LEN,
};
use latticeshield_crypto::{EncryptedChannel, FrameResult};
use rand_core::CryptoRngCore;

/// Limits of `max_frame_size`, the same as in the bridge and native client configuration.
const MIN_FRAME_SIZE: usize = 1024;
const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;

/// One thing that happened while processing bytes from the bridge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionEvent {
    /// Bytes to send to the bridge.
    Send(Vec<u8>),
    /// The bridge proved it holds the pinned key; `seal` works from here on.
    Established {
        /// Suite name, as in the configuration files (`p384-mlkem1024`).
        suite: String,
        /// SHA-384 fingerprint of the bridge key, in hex.
        fingerprint: String,
    },
    /// Decrypted application data, never empty.
    Data(Vec<u8>),
    /// The session failed here and is dead. Always the last event of a list.
    Error(SessionError),
}

/// A failure: a stable machine code and a message for people. Neither ever holds key
/// material or application data. `Display` is `code: message`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionError {
    code: &'static str,
    message: String,
}

impl SessionError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn violation(e: impl std::fmt::Display) -> Self {
        Self::new("protocol_violation", e.to_string())
    }

    fn dead() -> Self {
        Self::new("session_dead", "the session failed before; start a new one")
    }

    pub fn code(&self) -> &'static str {
        self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for SessionError {}

impl From<KeyFileError> for SessionError {
    fn from(e: KeyFileError) -> Self {
        Self::new("invalid_pinned_key", format!("pinned bridge key: {e}"))
    }
}

impl From<ErrorReason> for SessionError {
    fn from(reason: ErrorReason) -> Self {
        let code = match reason {
            ErrorReason::NoAcceptableSuite => "bridge_no_acceptable_suite",
            ErrorReason::UnsupportedVersion => "bridge_unsupported_version",
            ErrorReason::MalformedMessage => "bridge_malformed_message",
            ErrorReason::AuthenticationFailed => "bridge_authentication_failed",
            ErrorReason::ClientAuthRequired => "bridge_client_auth_required",
            ErrorReason::Unknown(_) => "bridge_unknown_error",
        };
        let n = reason.code();
        Self::new(code, format!("the bridge reported error {n}: {reason}"))
    }
}

impl From<WireError> for SessionError {
    fn from(e: WireError) -> Self {
        Self::violation(e)
    }
}

impl From<HandshakeError> for SessionError {
    fn from(e: HandshakeError) -> Self {
        use HandshakeError as H;
        match e {
            H::PeerReported(reason) => reason.into(),
            H::ServerAuthenticationFailed | H::ConfirmationFailed => {
                Self::new("server_auth_failed", e.to_string())
            }
            H::ClientAuthUnavailable => Self::new(
                "client_key_required",
                "the bridge requires a client key, and a browser session has none",
            ),
            H::Malformed(_)
            | H::UnsupportedVersion(_)
            | H::SuiteRejected(_)
            | H::KeyExchange(_) => Self::violation(e),
            // The first two are server-side errors; none is expected on a client.
            H::NoAcceptableSuite
            | H::ClientAuthenticationFailed
            | H::InvalidConfig
            | H::Internal => Self::new("internal_error", e.to_string()),
        }
    }
}

/// Boxed, so moving the state does not leave copies of the keys behind.
enum State {
    AwaitingServerHello(Box<ClientHandshake>),
    Established {
        channel: Box<EncryptedChannel>,
        /// A record was read: an error frame is no longer accepted.
        got_record: bool,
    },
    Dead,
}

/// See the module docs.
pub struct ClientSession {
    state: State,
    max_frame_size: usize,
    /// Received bytes that do not form a complete frame yet; less than one frame of the
    /// largest legal size.
    pending: Vec<u8>,
}

impl ClientSession {
    /// Starts a session with the bridge whose `LSK2` verifying-key file is `pinned_key`.
    /// Returns it with the ClientHello to send first, which offers every suite of that
    /// key's algorithm. `max_frame_size` is the largest record payload in both directions
    /// and must match the bridge's.
    pub fn start(
        pinned_key: &[u8],
        max_frame_size: usize,
        rng: &mut impl CryptoRngCore,
    ) -> Result<(Self, Vec<u8>), SessionError> {
        let key = decode_verifying_key(pinned_key)?;
        if !(MIN_FRAME_SIZE..=MAX_FRAME_SIZE).contains(&max_frame_size) {
            return Err(SessionError::new(
                "invalid_max_frame_size",
                format!("max frame size must be between {MIN_FRAME_SIZE} and {MAX_FRAME_SIZE} bytes, got {max_frame_size}"),
            ));
        }
        let config = ClientConfig::new(suites_for_algorithm(key.algorithm()), key, None)?;
        let (handshake, client_hello) = ClientHandshake::start(&config, rng)?;
        let session = Self {
            state: State::AwaitingServerHello(Box::new(handshake)),
            max_frame_size,
            pending: Vec::new(),
        };
        Ok((session, client_hello))
    }

    /// Processes bytes from the bridge, in any fragmentation, and returns what happened,
    /// in order. An incomplete frame waits for the next call. If the session fails, the
    /// list ends with [`SessionEvent::Error`]; what comes before it is valid.
    pub fn push(&mut self, bytes: &[u8], rng: &mut impl CryptoRngCore) -> Vec<SessionEvent> {
        let mut events = Vec::new();
        if let Err(e) = self.advance(bytes, &mut events, rng) {
            self.fail();
            events.push(SessionEvent::Error(e));
        }
        events
    }

    /// Encrypts application bytes and returns the records to send. Input longer than
    /// `max_frame_size` is split into several records; no input gives no bytes. Calling
    /// it before the session is established fails and leaves the session as it was.
    pub fn seal(&mut self, data: &[u8]) -> Result<Vec<u8>, SessionError> {
        let channel = match &mut self.state {
            State::Established { channel, .. } => channel,
            State::AwaitingServerHello(_) => {
                return Err(SessionError::new(
                    "not_established",
                    "application data cannot be sent before the session is established",
                ))
            }
            State::Dead => return Err(SessionError::dead()),
        };
        let mut out = Vec::new();
        for chunk in data.chunks(self.max_frame_size) {
            if channel.seal_frame(chunk, &mut out).is_err() {
                self.fail();
                return Err(HandshakeError::Internal.into());
            }
        }
        Ok(out)
    }

    /// Drops the keys and what was buffered; every later call fails.
    fn fail(&mut self) {
        self.state = State::Dead;
        self.pending = Vec::new();
    }

    fn advance(
        &mut self,
        bytes: &[u8],
        events: &mut Vec<SessionEvent>,
        rng: &mut impl CryptoRngCore,
    ) -> Result<(), SessionError> {
        let mut buf = std::mem::take(&mut self.pending);
        buf.extend_from_slice(bytes);
        let mut at = 0;
        loop {
            let rest = &buf[at..];
            at += match &mut self.state {
                State::AwaitingServerHello(_) => {
                    let Some(n) = handshake_frame_len(rest)? else {
                        break;
                    };
                    self.finish_handshake(&rest[..n], events, rng)?;
                    n
                }
                // The native client accepts an error frame in place of the first record.
                State::Established {
                    got_record: false, ..
                } if rest.first() == Some(&MessageType::Error.wire_id()) => {
                    let Some(n) = handshake_frame_len(rest)? else {
                        break;
                    };
                    return Err(ErrorFrame::decode(&rest[..n])?.reason.into());
                }
                State::Established {
                    channel,
                    got_record,
                } => {
                    let Some(n) = complete_frame_len(rest, self.max_frame_size)
                        .map_err(SessionError::violation)?
                    else {
                        break;
                    };
                    match channel
                        .open_frame(&rest[..n])
                        .map_err(SessionError::violation)?
                    {
                        FrameResult::Data(data) if data.is_empty() => {}
                        FrameResult::Data(data) => events.push(SessionEvent::Data(data)),
                        FrameResult::KeyRotate(_) => {
                            if channel.send_epoch_behind() {
                                let mut salt = [0u8; 32];
                                rng.fill_bytes(&mut salt);
                                let mut answer = Vec::new();
                                channel
                                    .seal_key_rotate(&salt, &mut answer)
                                    .map_err(|_| HandshakeError::Internal)?;
                                events.push(SessionEvent::Send(answer));
                            }
                        }
                    }
                    *got_record = true;
                    n
                }
                State::Dead => return Err(SessionError::dead()),
            };
        }
        buf.drain(..at);
        self.pending = buf;
        Ok(())
    }

    /// Verifies the server hello, then confirms the keys with one empty record (sequence
    /// 0) before anything else, as the bridge requires.
    fn finish_handshake(
        &mut self,
        frame: &[u8],
        events: &mut Vec<SessionEvent>,
        rng: &mut impl CryptoRngCore,
    ) -> Result<(), SessionError> {
        let State::AwaitingServerHello(handshake) = std::mem::replace(&mut self.state, State::Dead)
        else {
            return Err(SessionError::dead());
        };
        let session = handshake.finish(frame, rng)?.session;
        let (suite, role) = (session.suite(), session.role());
        let fingerprint = session.peer_fingerprint().ok_or(HandshakeError::Internal)?;
        let (c2s, s2c) = session.into_traffic_keys();
        let mut channel = Box::new(
            EncryptedChannel::new_v2(suite, role, c2s, s2c, self.max_frame_size)
                .map_err(|_| HandshakeError::Internal)?,
        );
        let mut confirmation = Vec::new();
        channel
            .seal_frame(&[], &mut confirmation)
            .map_err(|_| HandshakeError::Internal)?;
        events.push(SessionEvent::Send(confirmation));
        events.push(SessionEvent::Established {
            suite: suite.to_string(),
            fingerprint,
        });
        self.state = State::Established {
            channel,
            got_record: false,
        };
        Ok(())
    }
}

/// Total length of the handshake frame at the start of `buf` once all of it is there. A
/// header with an unknown type or a length over that type's limit is refused at once.
fn handshake_frame_len(buf: &[u8]) -> Result<Option<usize>, SessionError> {
    let Some(header) = buf.first_chunk::<HEADER_LEN>() else {
        return Ok(None);
    };
    let total = HEADER_LEN + FrameHeader::decode(*header)?.body_len;
    Ok((buf.len() >= total).then_some(total))
}
