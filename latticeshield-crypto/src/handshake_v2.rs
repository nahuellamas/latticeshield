//! Protocol v2 handshake state machines (L21), sans I/O.
//!
//! Both sides take and return whole frames as bytes; reading a frame from a
//! stream is the caller's job (`wire::FrameHeader::decode`, then a bounded read).
//! Every state is consumed by the step that uses it, so a state cannot be driven
//! twice and a failed handshake leaves nothing to reuse.
//!
//! Negotiation: the server takes, in its own preference order, the first suite
//! that it allows, that the client offered and whose signature algorithm is the
//! algorithm of its signing key; otherwise it fails with
//! [`HandshakeError::NoAcceptableSuite`]. Unknown offered ids are ignored.
//!
//! Client checks on M2, in this order, before any key is released: structure,
//! version, suite (offered, allowed, and of the pinned key's algorithm, compared
//! explicitly), key exchange, key schedule, server signature over `th` with the
//! server-hello context, confirmation MAC. The server accepts M3 only in the
//! state that requested it: it looks the accepted key up by the M3 key id and
//! verifies the client signature over the client-auth hash with the client-auth
//! context once, with that key only.
//!
//! Configurations are checked first. The client offers only the configured
//! suites of its pinned key's algorithm and refuses to start without one. The
//! server returns [`HandshakeError::InvalidConfig`] (no error frame) before
//! reading M1 when no allowed suite matches its signing key, or when client
//! authentication is on without an accepted key of that algorithm.
//!
//! Every error names the error frame the caller should send
//! ([`HandshakeError::error_frame`]); errors carry no secret material.

use rand_core::CryptoRngCore;
use sha2::{Digest, Sha384};
use thiserror::Error;

use crate::channel::ChannelRole;
use crate::kex::{server_key_share, ClientKeyShare, KexError, KexSecrets};
use crate::keyfile::{encode_verifying_key, fingerprint};
use crate::schedule::{CombinerInput, KeySchedule, TrafficKey, NONCE_LEN};
use crate::sig::{
    self, Signature, SigningKey, VerifyingKey, CLIENT_AUTH_CONTEXT, SERVER_HELLO_CONTEXT,
};
use crate::suite::SuiteId;
use crate::wire::{
    client_auth_hash, server_hello_signed_len, transcript_hash, ClientAuth, ClientHello,
    ErrorFrame, ErrorReason, MessageType, Offer, ServerHello, WireError, KEY_ID_LEN,
    MAX_OFFERED_SUITES,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum HandshakeError {
    #[error("invalid handshake configuration")]
    InvalidConfig,
    #[error("malformed message: {0}")]
    Malformed(WireError),
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u8),
    #[error("no acceptable suite")]
    NoAcceptableSuite,
    #[error("server chose suite 0x{0:04x}, which this client did not offer or cannot accept")]
    SuiteRejected(u16),
    #[error("key exchange failed: {0}")]
    KeyExchange(KexError),
    #[error("server authentication failed")]
    ServerAuthenticationFailed,
    #[error("key confirmation failed")]
    ConfirmationFailed,
    #[error("client authentication failed")]
    ClientAuthenticationFailed,
    #[error("server requires client authentication and no client key of the suite algorithm is configured")]
    ClientAuthUnavailable,
    #[error("peer reported {0:?}")]
    PeerReported(ErrorReason),
    #[error("internal handshake failure")]
    Internal,
}

impl From<WireError> for HandshakeError {
    fn from(e: WireError) -> Self {
        match e {
            WireError::UnsupportedVersion(v) => Self::UnsupportedVersion(v),
            e => Self::Malformed(e),
        }
    }
}

impl HandshakeError {
    /// Reason to send to the peer, `None` when nothing should be sent (local
    /// configuration error, internal failure, or the peer already reported one).
    pub fn error_reason(&self) -> Option<ErrorReason> {
        Some(match self {
            Self::Malformed(_) | Self::KeyExchange(_) => ErrorReason::MalformedMessage,
            Self::UnsupportedVersion(_) => ErrorReason::UnsupportedVersion,
            Self::NoAcceptableSuite | Self::SuiteRejected(_) => ErrorReason::NoAcceptableSuite,
            Self::ServerAuthenticationFailed
            | Self::ConfirmationFailed
            | Self::ClientAuthenticationFailed => ErrorReason::AuthenticationFailed,
            Self::ClientAuthUnavailable => ErrorReason::ClientAuthRequired,
            Self::InvalidConfig | Self::PeerReported(_) | Self::Internal => return None,
        })
    }

    /// The error frame to send before closing, if any.
    pub fn error_frame(&self) -> Option<Vec<u8>> {
        let reason = self.error_reason()?;
        ErrorFrame { reason }.encode().ok()
    }
}

/// Raw SHA-384 fingerprint of the verifying-key file: the M3 key id
/// (`keyfile::fingerprint` renders the same value in hex).
fn key_id(key: &VerifyingKey) -> [u8; KEY_ID_LEN] {
    Sha384::digest(encode_verifying_key(key)).into()
}

/// Decodes `frame` as `expected`, or as a peer error frame.
fn receive<T>(
    frame: &[u8],
    decode: impl Fn(&[u8]) -> Result<T, WireError>,
) -> Result<T, HandshakeError> {
    if frame.first() == Some(&MessageType::Error.wire_id()) {
        return Err(HandshakeError::PeerReported(
            ErrorFrame::decode(frame)?.reason,
        ));
    }
    Ok(decode(frame)?)
}

/// Client configuration. `suites` is the offer, in preference order.
pub struct ClientConfig {
    pub suites: Vec<SuiteId>,
    /// Pinned server verifying key; its algorithm limits the acceptable suites.
    pub server_key: VerifyingKey,
    /// Used only when the server requires client authentication.
    pub client_key: Option<SigningKey>,
}

/// Server configuration. `suites` is the allowed list, in preference order.
pub struct ServerConfig {
    pub suites: Vec<SuiteId>,
    pub signing_key: SigningKey,
    /// `Some` requires client authentication with one of these keys.
    pub client_keys: Option<Vec<VerifyingKey>>,
}

/// Keys and identities of a completed handshake. Traffic keys are zeroized on
/// drop; no Clone, and `Debug` prints only the suite and role.
pub struct Session {
    suite: SuiteId,
    role: ChannelRole,
    c2s: TrafficKey,
    s2c: TrafficKey,
    transcript_hash: Vec<u8>,
    peer_key: Option<VerifyingKey>,
}

impl Session {
    fn new(
        suite: SuiteId,
        role: ChannelRole,
        keys: KeySchedule,
        th: Vec<u8>,
        peer_key: Option<VerifyingKey>,
    ) -> Self {
        let (c2s, s2c) = keys.into_traffic_keys();
        Self {
            suite,
            role,
            c2s,
            s2c,
            transcript_hash: th,
            peer_key,
        }
    }

    pub fn suite(&self) -> SuiteId {
        self.suite
    }

    pub fn role(&self) -> ChannelRole {
        self.role
    }

    pub fn client_to_server(&self) -> &TrafficKey {
        &self.c2s
    }

    pub fn server_to_client(&self) -> &TrafficKey {
        &self.s2c
    }

    pub fn transcript_hash(&self) -> &[u8] {
        &self.transcript_hash
    }

    /// The authenticated peer key: the server key on the client; on the server,
    /// the accepted client key, or `None` without client authentication.
    pub fn peer_key(&self) -> Option<&VerifyingKey> {
        self.peer_key.as_ref()
    }

    /// SHA-384 fingerprint of [`Session::peer_key`] (`keyfile::fingerprint`).
    pub fn peer_fingerprint(&self) -> Option<String> {
        self.peer_key.as_ref().map(fingerprint)
    }

    /// `(c2s, s2c)` for the record layer.
    pub fn into_traffic_keys(self) -> (TrafficKey, TrafficKey) {
        (self.c2s, self.s2c)
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Session({:?}, {:?}, [REDACTED])", self.suite, self.role)
    }
}

/// Derives the key schedule for `th`; errors only on an internal length bug.
fn derive(
    suite: SuiteId,
    kex: &KexSecrets,
    hello: &ClientHello,
    m2: &ServerHello,
    th: &[u8],
) -> Result<KeySchedule, HandshakeError> {
    let (client_ecdh, ek) = hello.key_share(suite).ok_or(HandshakeError::Internal)?;
    let input = CombinerInput {
        ecdh_shared_secret: kex.ecdh(),
        kem_shared_secret: kex.kem(),
        kem_ciphertext: &m2.kem_ciphertext,
        client_ecdh_public: client_ecdh,
        server_ecdh_public: &m2.ecdh_public,
        kem_encapsulation_key: ek,
    };
    KeySchedule::derive(suite, &input, &hello.client_nonce, &m2.server_nonce, th)
        .map_err(|_| HandshakeError::Internal)
}

/// Client after sending M1. Holds the ephemeral secrets (zeroized on drop).
pub struct ClientHandshake<'a> {
    config: &'a ClientConfig,
    shares: Vec<ClientKeyShare>,
    hello: ClientHello,
    m1: Vec<u8>,
}

/// Result of a successful client handshake.
pub struct ClientFinished {
    pub session: Session,
    /// M3 to send when the server required client authentication.
    pub client_auth: Option<Vec<u8>>,
}

impl std::fmt::Debug for ClientFinished {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ClientFinished({:?}, m3: {})",
            self.session,
            self.client_auth.is_some()
        )
    }
}

impl<'a> ClientHandshake<'a> {
    /// Generates one key share per configured suite and returns the M1 frame.
    pub fn start(
        config: &'a ClientConfig,
        rng: &mut impl CryptoRngCore,
    ) -> Result<(Self, Vec<u8>), HandshakeError> {
        let s = &config.suites;
        let duplicate = s.iter().enumerate().any(|(i, x)| s[..i].contains(x));
        if s.is_empty() || s.len() > MAX_OFFERED_SUITES || duplicate {
            return Err(HandshakeError::InvalidConfig);
        }
        // Offer (and generate shares for) only the suites the pinned key can sign.
        let pinned = config.server_key.algorithm();
        let shares: Vec<_> = s
            .iter()
            .filter(|suite| suite.params().signature == pinned)
            .map(|&suite| ClientKeyShare::generate(suite, rng))
            .collect();
        if shares.is_empty() {
            return Err(HandshakeError::InvalidConfig);
        }
        let mut client_nonce = [0u8; NONCE_LEN];
        rng.fill_bytes(&mut client_nonce);
        let hello = ClientHello {
            client_nonce,
            offers: shares
                .iter()
                .map(|k| Offer::Known {
                    suite: k.suite(),
                    ecdh_public: k.ecdh_public_key().to_vec(),
                    kem_encapsulation_key: k.encapsulation_key().to_vec(),
                })
                .collect(),
        };
        let m1 = hello.encode().map_err(|_| HandshakeError::Internal)?;
        let state = Self {
            config,
            shares,
            hello,
            m1: m1.clone(),
        };
        Ok((state, m1))
    }

    /// Validates the M2 frame (or a peer error frame) and completes the handshake.
    pub fn finish(
        mut self,
        m2_frame: &[u8],
        rng: &mut impl CryptoRngCore,
    ) -> Result<ClientFinished, HandshakeError> {
        let m2 = receive(m2_frame, ServerHello::decode).map_err(|e| match e {
            HandshakeError::Malformed(WireError::UnknownSuite(id)) => {
                HandshakeError::SuiteRejected(id)
            }
            e => e,
        })?;
        let suite = m2.suite;
        let pinned = &self.config.server_key;
        let idx = self.shares.iter().position(|k| k.suite() == suite);
        let idx = match idx {
            Some(i)
                if self.config.suites.contains(&suite)
                    && suite.params().signature == pinned.algorithm() =>
            {
                i
            }
            _ => return Err(HandshakeError::SuiteRejected(suite.wire_id())),
        };
        let kex = self
            .shares
            .swap_remove(idx)
            .complete(&m2.ecdh_public, &m2.kem_ciphertext)
            .map_err(HandshakeError::KeyExchange)?;
        let th = transcript_hash(&self.m1, &m2_frame[..server_hello_signed_len(suite)])?;
        let keys = derive(suite, &kex, &self.hello, &m2, &th)?;
        let signature = Signature::from_bytes(suite.params().signature, &m2.signature)
            .map_err(|_| HandshakeError::ServerAuthenticationFailed)?;
        sig::verify(pinned, &th, SERVER_HELLO_CONTEXT, &signature)
            .map_err(|_| HandshakeError::ServerAuthenticationFailed)?;
        keys.confirmation()
            .verify(&th, &m2.confirmation_mac)
            .map_err(|_| HandshakeError::ConfirmationFailed)?;
        let client_auth = if m2.client_auth_required {
            let key = match &self.config.client_key {
                Some(k) if k.algorithm() == suite.params().signature => k,
                _ => return Err(HandshakeError::ClientAuthUnavailable),
            };
            let h = client_auth_hash(&self.m1, m2_frame)?;
            let s = sig::sign(key, &h, CLIENT_AUTH_CONTEXT, rng)
                .map_err(|_| HandshakeError::Internal)?;
            let m3 = ClientAuth {
                suite,
                key_id: key_id(&key.verifying_key()),
                signature: s.as_bytes().to_vec(),
            };
            Some(m3.encode().map_err(|_| HandshakeError::Internal)?)
        } else {
            None
        };
        Ok(ClientFinished {
            session: Session::new(suite, ChannelRole::Client, keys, th, Some(pinned.clone())),
            client_auth,
        })
    }
}

impl std::fmt::Debug for ClientHandshake<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientHandshake([REDACTED])")
    }
}

/// Server reply to M1: the M2 frame and what comes next.
pub struct ServerResponse<'a> {
    pub server_hello: Vec<u8>,
    pub next: ServerNext<'a>,
}

pub enum ServerNext<'a> {
    /// No client authentication: the handshake is complete.
    Done(Session),
    /// Client authentication required: complete with the M3 frame.
    AwaitClientAuth(ServerAwaitingClientAuth<'a>),
}

/// Server after sending M2 with `client_auth_required` set.
pub struct ServerAwaitingClientAuth<'a> {
    accepted: &'a [VerifyingKey],
    suite: SuiteId,
    keys: KeySchedule,
    th: Vec<u8>,
    auth_hash: Vec<u8>,
}

impl std::fmt::Debug for ServerResponse<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.next {
            ServerNext::Done(s) => write!(f, "ServerResponse(Done({s:?}))"),
            ServerNext::AwaitClientAuth(_) => {
                f.write_str("ServerResponse(AwaitClientAuth([REDACTED]))")
            }
        }
    }
}

/// Validates M1, negotiates the suite and builds M2.
pub fn server_respond<'a>(
    config: &'a ServerConfig,
    m1_frame: &[u8],
    rng: &mut impl CryptoRngCore,
) -> Result<ServerResponse<'a>, HandshakeError> {
    // The configuration is checked before anything is read or answered.
    let key_alg = config.signing_key.algorithm();
    let servable = config
        .suites
        .iter()
        .any(|s| s.params().signature == key_alg);
    let no_client_key = config
        .client_keys
        .as_ref()
        .is_some_and(|keys| !keys.iter().any(|k| k.algorithm() == key_alg));
    if !servable || no_client_key {
        return Err(HandshakeError::InvalidConfig);
    }
    let hello = receive(m1_frame, ClientHello::decode)?;
    let suite = config
        .suites
        .iter()
        .copied()
        .find(|s| s.params().signature == key_alg && hello.offered_suites().any(|o| o == *s))
        .ok_or(HandshakeError::NoAcceptableSuite)?;
    let (ecdh, ek) = hello.key_share(suite).ok_or(HandshakeError::Internal)?;
    let (share, kex) =
        server_key_share(suite, ecdh, ek, rng).map_err(HandshakeError::KeyExchange)?;
    let mut server_nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut server_nonce);
    let mut m2 = ServerHello {
        suite,
        server_nonce,
        ecdh_public: share.ecdh_public_key().to_vec(),
        kem_ciphertext: share.ciphertext().to_vec(),
        client_auth_required: config.client_keys.is_some(),
        signature: Vec::new(),
        confirmation_mac: Vec::new(),
    };
    let internal = |_| HandshakeError::Internal;
    let th = transcript_hash(m1_frame, &m2.encode_signed_part()?)?;
    let keys = derive(suite, &kex, &hello, &m2, &th)?;
    m2.signature = sig::sign(&config.signing_key, &th, SERVER_HELLO_CONTEXT, rng)
        .map_err(|_| HandshakeError::Internal)?
        .as_bytes()
        .to_vec();
    m2.confirmation_mac = keys.confirmation().mac(&th).map_err(internal)?;
    let server_hello = m2.encode()?;
    let next = match &config.client_keys {
        None => ServerNext::Done(Session::new(suite, ChannelRole::Server, keys, th, None)),
        Some(accepted) => ServerNext::AwaitClientAuth(ServerAwaitingClientAuth {
            accepted,
            suite,
            keys,
            auth_hash: client_auth_hash(m1_frame, &server_hello)?,
            th,
        }),
    };
    Ok(ServerResponse { server_hello, next })
}

impl ServerAwaitingClientAuth<'_> {
    /// Checks the M3 frame (or a peer error frame) and completes the handshake.
    pub fn finish(self, m3_frame: &[u8]) -> Result<Session, HandshakeError> {
        let m3 = receive(m3_frame, |f| ClientAuth::decode(self.suite, f))?;
        let alg = self.suite.params().signature;
        let signature = Signature::from_bytes(alg, &m3.signature)
            .map_err(|_| HandshakeError::ClientAuthenticationFailed)?;
        // Look the key up by id, then run exactly one verification; an unknown id
        // or a key of another algorithm fails without any verification.
        let peer = self
            .accepted
            .iter()
            .find(|k| k.algorithm() == alg && key_id(k) == m3.key_id)
            .ok_or(HandshakeError::ClientAuthenticationFailed)?;
        sig::verify(peer, &self.auth_hash, CLIENT_AUTH_CONTEXT, &signature)
            .map_err(|_| HandshakeError::ClientAuthenticationFailed)?;
        Ok(Session::new(
            self.suite,
            ChannelRole::Server,
            self.keys,
            self.th,
            Some(peer.clone()),
        ))
    }
}
