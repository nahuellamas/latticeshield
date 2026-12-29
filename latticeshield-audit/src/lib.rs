//! Tamper-evident audit log: JSON Lines chained with SHA-384, with checkpoints signed
//! by both SLH-DSA-SHA2-256s (FIPS 205) and ML-DSA-87. `OVERVIEW.md` has the byte
//! layouts, the guarantees and the limits.
//!
//! - [`keys`]: the SLH-DSA key pair, its `LSA1` key files, and the two-key sets.
//! - [`AuditLog`]: the single writer.
//! - [`verify`]: the verifier, a pure function over a reader and the two public keys.
//!
//! There is no clock and no random number generator in the crate: callers pass the
//! timestamp and the RNG.

mod disk;
mod format;
pub mod keys;
mod log;
mod verify;

pub use format::{
    Checkpoint, CHECKPOINT, CHECKPOINT_CONTEXT, GENESIS, MAX_LINE_LEN, ML_DSA_CONTEXT, RECOVERED,
};
pub use log::{AuditLog, LogError};
pub use verify::{verify, Failure, FailureKind, Report};
