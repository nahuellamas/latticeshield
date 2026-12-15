pub mod channel;
pub mod handshake;
pub mod handshake_v2;
pub mod kex;
pub mod keyfile;
pub mod schedule;
pub mod sig;
pub mod signing;
pub mod suite;
pub mod transport;
pub mod wire;

pub use channel::{traffic_keys, ChannelRole, EncryptedChannel, FrameError, FrameResult};
pub use handshake::{
    client_respond, parse_server_hello, parse_server_hello_signed, serialize_client_response,
    serialize_client_response_signed, ClientHello, ClientResponse, HandshakeError, ServerHandshake,
    SessionKey, CLIENT_RESPONSE_LEN, CLIENT_RESPONSE_SIGNED_LEN, SERVER_HELLO_LEN,
    SERVER_HELLO_SIGNED_LEN,
};
pub use signing::{
    generate_keypair, sign, v1_signing_key, v1_verifying_key, verify, Signature, SigningError,
    SigningKey, V1KeyError, VerifyingKey, SIGNATURE_LEN, SIGNING_KEY_LEN, VERIFYING_KEY_LEN,
};
// TODO(T4.3e): remove v1_signing_key, v1_verifying_key and V1KeyError with protocol v1.
