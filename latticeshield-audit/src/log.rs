//! The writer, for Unix only: it relies on `flock`, on truncation of an open file and on
//! syncing directories.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use latticeshield_crypto::sig;
use rand_core::CryptoRngCore;
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha384};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::disk::{create_beside, random_suffix, sync_parent};
use crate::format::{
    chain_start, checkpoint_message, genesis_data, hex, is_utc_timestamp, Checkpoint,
    CheckpointData, Head, Line, LogId, RecoveredData, CHECKPOINT, CHECKPOINT_CONTEXT, GENESIS,
    MAX_LINE_LEN, ML_DSA_CONTEXT, RECOVERED,
};
use crate::keys::SigningKeys;
use crate::verify::{check_line, verify, Failure, FailureKind, GoodLine, Report};

/// Error of [`AuditLog`]. After any of them but `Io` and `Broken` the log is exactly as
/// it was.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum LogError {
    #[error("{}: {reason}", path.display())]
    Io { path: PathBuf, reason: io::Error },
    #[error("{}: another writer has this log open", path.display())]
    Locked { path: PathBuf },
    /// The existing file does not verify. If the failure is
    /// [`FailureKind::IncompleteTail`] and there are good lines before it,
    /// [`AuditLog::recover`] can remove the tail.
    #[error("{}: refusing to append to a damaged log: {failure}", path.display())]
    Damaged { path: PathBuf, failure: Failure },
    /// The file is there but holds nothing: the log was truncated, or a crash came
    /// before its first line. [`AuditLog::recover`] starts it again and records that.
    #[error("{}: the log file is empty", path.display())]
    Empty { path: PathBuf },
    /// [`AuditLog::recover`] found no good line, so nothing says this is a log.
    #[error("{}: no complete genesis line, so this is not a log to recover", path.display())]
    NotALog { path: PathBuf },
    #[error("{}: log file has mode {mode:o}, writable by group or others; run chmod go-w", path.display())]
    InsecurePermissions { path: PathBuf, mode: u32 },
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
/// The file is locked (`flock`) while it is open, so a second writer is refused.
/// Dropping the value without [`AuditLog::close`] loses no line, but leaves the lines
/// after the last checkpoint unsigned.
///
/// The writer goes on from its own memory and does not read the file again: a change
/// made to the file under it is found by the next verification.
pub struct AuditLog {
    file: File,
    path: PathBuf,
    keys: Arc<SigningKeys>,
    state: Report,
    broken: bool,
}

impl AuditLog {
    /// Opens the log at `path`, or creates it with a random log id from `rng` if nothing
    /// is there. An existing log is synced, read and verified whole, and refused if
    /// anything in it fails; it is not written to. An empty file is refused, because a
    /// log truncated to nothing must not start again unnoticed; so is a file that group
    /// or others can write.
    ///
    /// A symlink to an existing log is followed; one that leads nowhere is an error.
    ///
    /// A new log is written under a temporary name, `.<log name>.new-<random>`, and gets
    /// its own by a hard link once its first line is on disk, so it is never seen empty or
    /// started twice. If something else creates `path` meanwhile, that is opened as an
    /// existing log. A crash can leave the temporary file, which nothing uses. A file
    /// system without hard links gives an error.
    pub fn open(
        path: &Path,
        keys: Arc<SigningKeys>,
        ts: &str,
        rng: &mut impl CryptoRngCore,
    ) -> Result<Self, LogError> {
        check_timestamp(ts)?;
        match open_file(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Self::create(path, keys, ts, rng),
            result => Self::open_existing(result.map_err(io_error(path))?, path, keys),
        }
    }

    fn open_existing(file: File, path: &Path, keys: Arc<SigningKeys>) -> Result<Self, LogError> {
        let log = Self::load(file, path, keys)?;
        if log.is_empty()? {
            let path = path.to_path_buf();
            return Err(LogError::Empty { path });
        }
        log.ready()
    }

    /// Creates the log at `path`, where nothing was found.
    fn create(
        path: &Path,
        keys: Arc<SigningKeys>,
        ts: &str,
        rng: &mut impl CryptoRngCore,
    ) -> Result<Self, LogError> {
        let (tmp, file) = create_beside(path, 0o600, || {
            let mut name = OsString::from(".");
            name.push(path.file_name().unwrap_or_default());
            name.push(format!(".new-{:016x}", random_suffix()));
            name
        })
        .map_err(io_error(path))?;
        let started = Self::load(file, path, keys.clone()).and_then(|mut log| {
            log.begin(ts, rng, None)?;
            Ok(log)
        });
        // Locked and with its first line before it has the name; fails if that is taken.
        let linked = started.map(|log| (log, std::fs::hard_link(&tmp, path)));
        let _ = std::fs::remove_file(&tmp);
        match linked? {
            (log, Ok(())) => {
                log.sync_directory()?;
                Ok(log)
            }
            (_, Err(e)) if e.kind() == io::ErrorKind::AlreadyExists => match open_file(path) {
                Ok(file) => Self::open_existing(file, path, keys),
                Err(again) if again.kind() == io::ErrorKind::NotFound && path.is_symlink() => {
                    let why = "a symlink that points to no file";
                    Err(io_error(path)(io::Error::new(e.kind(), why)))
                }
                Err(again) => Err(io_error(path)(again)),
            },
            (_, Err(e)) => {
                let why = format!(
                    "hard link failed: {e}; creating an audit log needs a file system with hard links"
                );
                Err(io_error(path)(io::Error::new(e.kind(), why)))
            }
        }
    }

    /// Opens an existing log like [`AuditLog::open`], but repairs two kinds of damage
    /// and records it in a `recovered` line; a log with neither is not changed.
    ///
    /// - Good lines followed by an incomplete one: the bytes of that tail are written
    ///   and synced to a new file next to the log, `<log name>.removed-<seq>`, with the
    ///   sequence number of the line they were (then `-2`, `-3`... if that name is
    ///   taken), and only then removed from the log. If the call fails after that, the
    ///   new file is the only trace of the removal.
    /// - An empty file: it gets a genesis line and the `recovered` line, which has no
    ///   bytes, in one write.
    ///
    /// A file with bytes but no good line is refused: nothing says it is a log.
    pub fn recover(
        path: &Path,
        keys: Arc<SigningKeys>,
        ts: &str,
        rng: &mut impl CryptoRngCore,
    ) -> Result<Self, LogError> {
        check_timestamp(ts)?;
        let file = open_file(path).map_err(io_error(path))?;
        let mut log = Self::load(file, path, keys)?;
        if log.is_empty()? {
            log.begin(ts, rng, Some(&recovered(&[], None)))?;
            return log.ready();
        }
        let kind = log.state.failure.map(|f| f.kind);
        let Some(FailureKind::IncompleteTail { bytes }) = kind else {
            return log.ready();
        };
        if log.state.lines == 0 {
            let path = path.to_path_buf();
            return Err(LogError::NotALog { path });
        }
        let mut tail = vec![0; bytes];
        log.file
            .read_exact_at(&mut tail, log.state.bytes)
            .map_err(io_error(path))?;
        let name = log.save_removed(&tail)?;
        log.file
            .set_len(log.state.bytes)
            .and_then(|()| log.file.sync_all())
            .map_err(io_error(path))?;
        log.state.failure = None;
        log.write(ts, RECOVERED, &recovered(&tail, Some(name)))?;
        log.ready()
    }

    /// Checks, locks, syncs and verifies the file. The state of an empty one has a
    /// failure, as the verifier refuses it.
    fn load(file: File, path: &Path, keys: Arc<SigningKeys>) -> Result<Self, LogError> {
        let meta = file.metadata().map_err(io_error(path))?;
        if !meta.is_file() {
            let e = io::Error::new(io::ErrorKind::InvalidInput, "not a regular file");
            return Err(io_error(path)(e));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            let path = path.to_path_buf();
            return Err(LogError::InsecurePermissions { path, mode });
        }
        lock(&file, path)?;
        // A writer that died before its own sync leaves lines that can be read but are
        // not on disk: they must be, before anything is built on them.
        file.sync_all().map_err(io_error(path))?;
        let state = verify(BufReader::new(&file), keys.verifying_keys(), None);
        Ok(Self {
            file,
            path: path.to_path_buf(),
            keys,
            state: state.map_err(io_error(path))?,
            broken: false,
        })
    }

    /// Whether the file, now locked, holds nothing.
    fn is_empty(&self) -> Result<bool, LogError> {
        let meta = self.file.metadata().map_err(io_error(&self.path))?;
        Ok(meta.len() == 0)
    }

    /// The last step of opening an existing log: it has no failure, and its name is on
    /// disk.
    fn ready(self) -> Result<Self, LogError> {
        self.refuse_damage()?;
        self.sync_directory()?;
        Ok(self)
    }

    /// Syncs the directory of the file itself, not of a symlink to it.
    fn sync_directory(&self) -> Result<(), LogError> {
        self.path
            .canonicalize()
            .and_then(|real| sync_parent(&real))
            .map_err(io_error(&self.path))
    }

    /// Writes the incomplete last line to a new file next to the log and returns the
    /// name of that file, which is removed if that fails: the tail is still in the log.
    fn save_removed(&self, tail: &[u8]) -> Result<String, LogError> {
        let real = self.path.canonicalize().map_err(io_error(&self.path))?;
        let seq = self.state.lines + 1;
        let mut attempt = 0;
        let (path, mut file) = create_beside(&real, 0o600, || {
            attempt += 1;
            let mut name = real.file_name().unwrap_or_default().to_owned();
            name.push(format!(".removed-{seq}"));
            if attempt > 1 {
                name.push(format!("-{attempt}"));
            }
            name
        })
        .map_err(io_error(&self.path))?;
        let saved = file
            .write_all(tail)
            .and_then(|()| file.sync_all())
            .and_then(|()| sync_parent(&path));
        if let Err(e) = saved {
            let _ = std::fs::remove_file(&path);
            return Err(io_error(&path)(e));
        }
        let name = path.file_name().unwrap_or_default();
        Ok(name.to_string_lossy().into_owned())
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

    /// Writes the genesis line, and in the same write the `recovered` line if there is
    /// one, so no crash between them leaves a new log that says nothing of the restart.
    fn begin(
        &mut self,
        ts: &str,
        rng: &mut impl CryptoRngCore,
        recovered: Option<&RecoveredData>,
    ) -> Result<(), LogError> {
        let mut state = Report::default();
        let mut log_id: LogId = [0; 16];
        rng.fill_bytes(&mut log_id);
        let data = genesis_data(&log_id, self.keys.verifying_keys());
        let (mut bytes, good) =
            self.next_line(&state, &chain_start(&log_id), ts, GENESIS, &data)?;
        state.add(good);
        if let Some(data) = recovered {
            let head = state.head.expect("a genesis line gives a head");
            let (more, good) = self.next_line(&state, &head, ts, RECOVERED, data)?;
            bytes.extend(more);
            state.add(good);
        }
        self.store(&bytes)?;
        self.state = state;
        Ok(())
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
        let mut opt_rand = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(opt_rand.as_mut());
        let slh = self
            .keys
            .slh
            .0
            .try_sign_with_context(&message, CHECKPOINT_CONTEXT, Some(&opt_rand[..]))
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
        match self.state.last_checkpoint() {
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
        self.check_not_broken()?;
        let (_, head) = self.chain();
        let (bytes, good) = self.next_line(&self.state, &head, ts, kind, data)?;
        self.store(&bytes)?;
        self.state.add(good);
        Ok(())
    }

    /// Builds the line after those `state` describes, newline included, and checks it with
    /// the verifier's own rule.
    fn next_line(
        &self,
        state: &Report,
        head: &Head,
        ts: &str,
        kind: &str,
        data: &impl Serialize,
    ) -> Result<(Vec<u8>, GoodLine), LogError> {
        let line = Line {
            seq: state.lines + 1,
            ts: ts.to_owned(),
            kind: kind.to_owned(),
            data,
            prev: hex(head),
        };
        let mut bytes = serde_json::to_vec(&line).map_err(|e| io_error(&self.path)(e.into()))?;
        if bytes.len() > MAX_LINE_LEN {
            return Err(LogError::LineTooLong(bytes.len()));
        }
        let good =
            check_line(&bytes, state, self.keys.verifying_keys()).map_err(LogError::Refused)?;
        bytes.push(b'\n');
        Ok((bytes, good))
    }

    /// Writes and syncs whole lines.
    fn store(&mut self, bytes: &[u8]) -> Result<(), LogError> {
        let written = self.file.write_all(bytes);
        if let Err(e) = written.and_then(|()| self.file.sync_data()) {
            self.broken = true;
            return Err(io_error(&self.path)(e));
        }
        Ok(())
    }
}

fn recovered(removed: &[u8], saved_as: Option<String>) -> RecoveredData {
    RecoveredData {
        removed_bytes: removed.len() as u64,
        removed_sha384: hex(&Sha384::digest(removed)),
        saved_as,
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

/// Opens an existing file.
fn open_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).append(true).open(path)
}

/// Takes the writer lock, released when the file is closed (also by a crash).
fn lock(file: &File, path: &Path) -> Result<(), LogError> {
    // SAFETY: the descriptor belongs to `file`, which outlives the call.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::WouldBlock {
            let path = path.to_path_buf();
            return Err(LogError::Locked { path });
        }
        return Err(io_error(path)(e));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::parse_line;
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

    /// The checkpoint OpenSSL signed, in the place it was signed for: with a damaged
    /// ML-DSA signature it is refused although the SLH-DSA one is good.
    #[test]
    fn a_checkpoint_with_only_the_ml_dsa_signature_wrong_is_not_written() {
        let log: &[u8] = include_bytes!("../tests/vectors/openssl_log.jsonl");
        let lines: Vec<&[u8]> = log.split_inclusive(|b| *b == b'\n').collect();
        let path = scratch("ml-dsa");
        std::fs::write(&path, lines[..3].concat()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let seeds = [[0x51; 32], [0x52; 32], [0x53; 32]].concat();
        let ml = sig::SigningKey::from_seed(SignatureAlgorithm::MlDsa87, &[0x54; 32]).unwrap();
        let keys = SigningKeys::new(SlhSigningKey::from_seeds(&seeds), ml).unwrap();
        let mut log = AuditLog::open(&path, Arc::new(keys), TS, &mut OsRng).unwrap();
        let good: Line<CheckpointData> = parse_line(&lines[3][..lines[3].len() - 1]).unwrap();
        let mut data = good.data;
        let last = data.ml_dsa.pop().unwrap();
        data.ml_dsa.push(if last == '0' { '1' } else { '0' });
        let e = log.write(TS, CHECKPOINT, &data).unwrap_err();
        assert!(
            matches!(e, LogError::Refused(FailureKind::BadMlDsaSignature)),
            "{e:?}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), lines[..3].concat());
        data.ml_dsa.pop();
        data.ml_dsa.push(last);
        log.write(TS, CHECKPOINT, &data).unwrap();
        assert_eq!(log.state().checkpoints.len(), 1);
        std::fs::remove_file(&path).unwrap();
    }
}
