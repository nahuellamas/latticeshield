//! Tamper-evident audit log: JSON Lines chained with SHA-384, with checkpoints signed
//! by both SLH-DSA-SHA2-256s (FIPS 205) and ML-DSA-87. `OVERVIEW.md` has the byte
//! layouts, the guarantees and the limits.
//!
//! - [`keys`]: the SLH-DSA key pair, its `LSA1` key files, and the two-key sets.
//! - `AuditLog`: the single writer, on Unix only.
//! - [`verify`]: the verifier, a pure function over a reader and the two public keys.
//!
//! There is no clock in the crate, and everything random in a key or in a log comes from
//! the RNG the caller passes.

mod disk;
mod format;
pub mod keys;
#[cfg(unix)]
mod log;
mod verify;

pub use disk::sync_parent;
pub use format::{
    Checkpoint, CHECKPOINT, CHECKPOINT_CONTEXT, GENESIS, MAX_LINE_LEN, ML_DSA_CONTEXT, RECOVERED,
};
#[cfg(unix)]
pub use log::{AuditLog, LogError};
pub use verify::{verify, ExpectedCheckpoint, Failure, FailureKind, Report};
