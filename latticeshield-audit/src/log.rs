//! The writer.

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use latticeshield_crypto::sig;
use rand_core::CryptoRngCore;
use serde::Serialize;
use serde_json::{Map, Value};
use thiserror::Error;

use crate::disk::sync_parent;
use crate::format::{
    chain_start, checkpoint_message, genesis_data, hex, is_utc_timestamp, Checkpoint,
    CheckpointData, Head, Line, LogId, CHECKPOINT, CHECKPOINT_CONTEXT, GENESIS, MAX_LINE_LEN,
    ML_DSA_CONTEXT, RECOVERED,
};
use crate::keys::SigningKeys;
use crate::verify::{check_line, verify, Failure, FailureKind, Report};

/// Error of [`AuditLog`]. After any of them but `Io` and `Broken` the file is exactly
/// as it was.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LogError {
    #[error("{}: {reason}", path.display())]
    Io { path: PathBuf, reason: io::Error },
    #[error("{}: another writer has this log open", path.display())]
    Locked { path: PathBuf },
    /// The existing file does not verify. If the failure is
    /// [`FailureKind::IncompleteTail`], [`AuditLog::recover`] can remove the tail.
    #[error("{}: refusing to append to a damaged log: {failure}", path.display())]
    Damaged { path: PathBuf, failure: Failure },
    #[error("`{0}` is not a UTC timestamp such as 2027-01-02T03:04:05Z")]
    InvalidTimestamp(String),
    #[error("the event kind `{0}` is reserved for the log itself")]
    ReservedKind(String),
    #[error("the event takes a line of {0} bytes, the maximum is {MAX_LINE_LEN}")]
    LineTooLong(usize),
    /// The verifier refuses the new line, so it was not written: data nested too
    /// deeply, or a signature that did not verify right after it was made.
    #[error("the new line would not verify: {0}")]
    Refused(FailureKind),
    #[error("signing the checkpoint failed")]
    SigningFailed,
    /// An earlier write or sync failed, so what the file holds is not known.
    #[error("{}: an earlier write failed; open the log again", path.display())]
    Broken { path: PathBuf },
}

/// An audit log open for appending. Every line is written and synced
/// (`File::sync_data`) before the call that adds it returns.
///
/// On Unix the file is locked (`flock`) while it is open, so a second writer is
/// refused; on other platforms the caller must make sure there is only one. Dropping
/// the value without [`AuditLog::close`] loses no line, but leaves the lines after the
/// last checkpoint unsigned.
pub struct AuditLog {
    file: File,
    path: PathBuf,
    keys: Arc<SigningKeys>,
    state: Report,
    broken: bool,
}

impl AuditLog {
    /// Opens the log at `path`, or creates it with a random log id from `rng` if there
    /// is no file or an empty one. An existing log is read and verified whole, and
    /// refused if anything in it fails; it is not written to.
    pub fn open(
        path: &Path,
        keys: Arc<SigningKeys>,
        ts: &str,
        rng: &mut impl CryptoRngCore,
    ) -> Result<Self, LogError> {
        check_timestamp(ts)?;
        let mut log = Self::load(path, keys, true)?;
        log.refuse_damage()?;
        if log.state.lines == 0 {
            log.begin(ts, rng)?;
        }
        Ok(log)
    }

    /// Opens an existing log like [`AuditLog::open`], but if its only failure is an
    /// incomplete last line, removes exactly that tail and appends a `recovered` line
    /// with its length. A log without that failure is not changed.
    pub fn recover(
        path: &Path,
        keys: Arc<SigningKeys>,
        ts: &str,
        rng: &mut impl CryptoRngCore,
    ) -> Result<Self, LogError> {
        check_timestamp(ts)?;
        let mut log = Self::load(path, keys, false)?;
        let kind = log.state.failure.map(|f| f.kind);
        let Some(FailureKind::IncompleteTail { bytes }) = kind else {
            log.refuse_damage()?;
            if log.state.lines == 0 {
                log.begin(ts, rng)?;
            }
            return Ok(log);
        };
        log.file
            .set_len(log.state.bytes)
            .and_then(|()| log.file.sync_all())
            .map_err(io_error(path))?;
        log.state.failure = None;
        if log.state.lines == 0 {
            log.begin(ts, rng)?;
        }
        let mut data = Map::new();
        data.insert("removed_bytes".into(), bytes.into());
        log.write(ts, RECOVERED, &data)?;
        Ok(log)
    }

    /// Opens, locks and verifies the file; an empty one gives an empty state.
    fn load(path: &Path, keys: Arc<SigningKeys>, create: bool) -> Result<Self, LogError> {
        let mut options = OpenOptions::new();
        options.read(true).append(true).create(create);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(path).map_err(io_error(path))?;
        let meta = file.metadata().map_err(io_error(path))?;
        if !meta.is_file() {
            let e = io::Error::new(io::ErrorKind::InvalidInput, "not a regular file");
            return Err(io_error(path)(e));
        }
        lock(&file, path)?;
        // Read after taking the lock: another writer may have added lines before.
        let len = file.metadata().map_err(io_error(path))?.len();
        let state = if len == 0 {
            Report::default()
        } else {
            verify(BufReader::new(&file), keys.verifying_keys()).map_err(io_error(path))?
        };
        Ok(Self {
            file,
            path: path.to_path_buf(),
            keys,
            state,
            broken: false,
        })
    }

    fn refuse_damage(&self) -> Result<(), LogError> {
        match self.state.failure {
            None => Ok(()),
            Some(failure) => Err(LogError::Damaged {
                path: self.path.clone(),
                failure,
            }),
        }
    }

    fn begin(&mut self, ts: &str, rng: &mut impl CryptoRngCore) -> Result<(), LogError> {
        let mut log_id: LogId = [0; 16];
        rng.fill_bytes(&mut log_id);
        let data = genesis_data(&log_id, self.keys.verifying_keys());
        self.write_after(&chain_start(&log_id), ts, GENESIS, &data)?;
        sync_parent(&self.path).map_err(io_error(&self.path))
    }

    /// Appends an event and returns its sequence number. The kinds `genesis`,
    /// `checkpoint` and `recovered` are the log's own.
    pub fn append(
        &mut self,
        ts: &str,
        kind: &str,
        data: &Map<String, Value>,
    ) -> Result<u64, LogError> {
        if [GENESIS, CHECKPOINT, RECOVERED].contains(&kind) {
            return Err(LogError::ReservedKind(kind.to_owned()));
        }
        check_timestamp(ts)?;
        self.write(ts, kind, data)?;
        Ok(self.state.lines)
    }

    /// Signs the log up to its last line and appends the checkpoint. The SLH-DSA
    /// signature takes from a tenth of a second to seconds depending on the machine,
    /// and nothing can be appended meanwhile: do not call this on a hot path.
    pub fn checkpoint(
        &mut self,
        ts: &str,
        rng: &mut impl CryptoRngCore,
    ) -> Result<Checkpoint, LogError> {
        check_timestamp(ts)?;
        self.check_not_broken()?;
        let (log_id, head) = self.chain();
        let seq = self.state.lines + 1;
        let message = checkpoint_message(&log_id, seq, &head);
        let mut opt_rand = [0u8; 32];
        rng.fill_bytes(&mut opt_rand);
        let slh = self
            .keys
            .slh
            .0
            .try_sign_with_context(&message, CHECKPOINT_CONTEXT, Some(&opt_rand))
            .map(Box::new)
            .map_err(|_| LogError::SigningFailed)?;
        let ml = sig::sign(&self.keys.ml, &message, ML_DSA_CONTEXT, rng)
            .map_err(|_| LogError::SigningFailed)?;
        let data = CheckpointData {
            head: hex(&head),
            slh_dsa: hex(&slh.to_bytes()),
            ml_dsa: hex(ml.as_bytes()),
        };
        // Verifies both signatures before anything is written.
        self.write(ts, CHECKPOINT, &data)?;
        Ok(Checkpoint { seq, head })
    }

    /// Closes the log with a checkpoint as its last line, and returns it. If the last
    /// line already is one, no other is added.
    pub fn close(mut self, ts: &str, rng: &mut impl CryptoRngCore) -> Result<Checkpoint, LogError> {
        self.check_not_broken()?;
        match self.state.last_checkpoint {
            Some(last) if last.seq == self.state.lines => Ok(last),
            _ => self.checkpoint(ts, rng),
        }
    }

    /// What the verifier says of the log as it is now.
    pub fn state(&self) -> &Report {
        &self.state
    }

    fn check_not_broken(&self) -> Result<(), LogError> {
        if self.broken {
            let path = self.path.clone();
            return Err(LogError::Broken { path });
        }
        Ok(())
    }

    /// The log id and the current chain value. Every constructor leaves a genesis line,
    /// so both are known.
    fn chain(&self) -> (LogId, Head) {
        let state = self.state.log_id.zip(self.state.head);
        state.expect("an open log has a genesis line")
    }

    fn write(&mut self, ts: &str, kind: &str, data: &impl Serialize) -> Result<(), LogError> {
        let (_, head) = self.chain();
        self.write_after(&head, ts, kind, data)
    }

    /// Builds the next line, checks it with the verifier's own rule, and only then
    /// writes and syncs it.
    fn write_after(
        &mut self,
        head: &Head,
        ts: &str,
        kind: &str,
        data: &impl Serialize,
    ) -> Result<(), LogError> {
        self.check_not_broken()?;
        let line = Line {
            seq: self.state.lines + 1,
            ts: ts.to_owned(),
            kind: kind.to_owned(),
            data,
            prev: hex(head),
        };
        let mut bytes = serde_json::to_vec(&line).map_err(|e| io_error(&self.path)(e.into()))?;
        if bytes.len() > MAX_LINE_LEN {
            return Err(LogError::LineTooLong(bytes.len()));
        }
        let mut state = self.state.clone();
        check_line(&bytes, &mut state, self.keys.verifying_keys()).map_err(LogError::Refused)?;
        bytes.push(b'\n');
        let written = self.file.write_all(&bytes);
        if let Err(e) = written.and_then(|()| self.file.sync_data()) {
            self.broken = true;
            return Err(io_error(&self.path)(e));
        }
        self.state = state;
        Ok(())
    }
}

fn check_timestamp(ts: &str) -> Result<(), LogError> {
    if is_utc_timestamp(ts) {
        return Ok(());
    }
    Err(LogError::InvalidTimestamp(ts.to_owned()))
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> LogError + '_ {
    move |reason| LogError::Io {
        path: path.to_path_buf(),
        reason,
    }
}

/// Takes the writer lock, released when the file is closed (also by a crash).
fn lock(file: &File, path: &Path) -> Result<(), LogError> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: the descriptor belongs to `file`, which outlives the call.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::WouldBlock {
                let path = path.to_path_buf();
                return Err(LogError::Locked { path });
            }
            return Err(io_error(path)(e));
        }
    }
    #[cfg(not(unix))]
    let _ = (file, path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::SlhSigningKey;
    use latticeshield_crypto::suite::SignatureAlgorithm;
    use rand_core::OsRng;

    const TS: &str = "2027-02-03T04:05:06Z";

    fn new_log(path: &Path) -> AuditLog {
        let _ = std::fs::remove_file(path);
        let (ml, _) = sig::generate(SignatureAlgorithm::MlDsa87, &mut OsRng);
        let keys = SigningKeys::new(SlhSigningKey::generate(&mut OsRng), ml).unwrap();
        AuditLog::open(path, Arc::new(keys), TS, &mut OsRng).unwrap()
    }

    fn scratch(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("ls-audit-unit-{}-{name}", std::process::id()))
    }

    /// The step between signing and writing: signatures that do not verify, as a fault
    /// while signing would give, never reach the file.
    #[test]
    fn a_checkpoint_whose_signatures_do_not_verify_is_not_written() {
        let path = scratch("signatures");
        let mut log = new_log(&path);
        let before = std::fs::read(&path).unwrap();
        let data = CheckpointData {
            head: hex(&log.chain().1),
            slh_dsa: hex(&[1; 29_792]),
            ml_dsa: hex(&[1; 4627]),
        };
        let e = log.write(TS, CHECKPOINT, &data).unwrap_err();
        assert!(
            matches!(e, LogError::Refused(FailureKind::BadSlhDsaSignature)),
            "{e:?}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(log.append(TS, "k", &Map::new()).unwrap(), 2);
        std::fs::remove_file(&path).unwrap();
    }

    /// After a failed write the file may hold part of a line, so the writer stops until
    /// the log is opened, and verified, again.
    #[test]
    fn a_failed_write_stops_the_writer() {
        let path = scratch("write");
        let mut log = new_log(&path);
        let good = std::mem::replace(&mut log.file, File::open(&path).unwrap());
        let e = log.append(TS, "k", &Map::new()).unwrap_err();
        assert!(
            matches!(&e, LogError::Io { path: p, .. } if *p == path),
            "{e:?}"
        );
        log.file = good;
        for e in [
            log.append(TS, "k", &Map::new()).err(),
            log.checkpoint(TS, &mut OsRng).err(),
        ] {
            assert!(matches!(e, Some(LogError::Broken { .. })), "{e:?}");
        }
        let keys = log.keys.clone();
        assert_eq!(log.state().lines, 1);
        assert!(matches!(
            log.close(TS, &mut OsRng),
            Err(LogError::Broken { .. })
        ));
        let mut log = AuditLog::open(&path, keys, TS, &mut OsRng).unwrap();
        assert_eq!(log.append(TS, "k", &Map::new()).unwrap(), 2);
        std::fs::remove_file(&path).unwrap();
    }
}
