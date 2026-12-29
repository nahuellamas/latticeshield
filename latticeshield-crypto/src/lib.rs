//! LatticeShield cryptographic core: wire protocol v2.
//!
//! - [`suite`]: the suite registry (0x0001 X25519 + ML-KEM-768 + ML-DSA-65 +
//!   HKDF-SHA256, 0x0002 P-384 + ML-KEM-1024 + ML-DSA-87 + HKDF-SHA384).
//! - [`kex`]: per-suite ECDH and ML-KEM key exchange.
//! - [`sig`]: ML-DSA-65 and ML-DSA-87 signatures with a context string.
//! - [`keyfile`]: `LSK2` key files and SHA-384 fingerprints.
//! - [`relsig`]: `LSS1` signature files of offline-signed releases.
//! - [`schedule`]: combiner and key schedule.
//! - [`wire`]: handshake messages and the transcript hash.
//! - [`handshake_v2`]: client and server handshake state machines.
//! - `transport`: handshake drivers over an async stream (feature `transport`).
//! - [`channel`]: the AES-256-GCM record layer built from the v2 traffic keys.
//!
//! Cargo features, both on by default: `transport` (everything that needs tokio: the
//! `transport` module and the async functions of [`EncryptedChannel`]) and
//! `keyfile-io` (saving and loading key files on disk). Without them the crate does no
//! I/O and builds for `wasm32-unknown-unknown`; callers always pass the RNG.

pub mod channel;
pub mod handshake_v2;
pub mod kex;
pub mod keyfile;
pub mod relsig;
pub mod schedule;
pub mod sig;
pub mod suite;
#[cfg(feature = "transport")]
pub mod transport;
pub mod wire;

pub use channel::{ChannelRole, EncryptedChannel, FrameError, FrameResult};
