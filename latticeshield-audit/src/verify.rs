//! The verifier.

use std::fmt;
use std::io::{self, BufRead, Read};

use latticeshield_crypto::sig;
use latticeshield_crypto::suite::SignatureAlgorithm;
use serde_json::{Map, Value};
use slh_dsa::Sha2_256s;
use thiserror::Error;

use crate::format::{
    chain_next, chain_start, checkpoint_message, genesis_data, hex, parse_line, unhex, Checkpoint,
    CheckpointData, GenesisData, Head, LogId, RecoveredData, CHECKPOINT, CHECKPOINT_CONTEXT,
    GENESIS, MAX_LINE_LEN, ML_DSA_CONTEXT, RECOVERED,
};
use crate::keys::VerifyingKeys;

/// What is wrong with the line named in a [`Failure`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum FailureKind {
    #[error("malformed line")]
    MalformedLine,
    #[error("line longer than {MAX_LINE_LEN} bytes")]
    LineTooLong,
    #[error("the log does not start with a genesis line")]
    MissingGenesis,
    #[error("a second genesis line")]
    RepeatedGenesis,
    #[error("sequence number {found}, expected {expected}")]
    Sequence { expected: u64, found: u64 },
    /// `prev` is not the chain value of the lines before it: one of them was changed,
    /// removed, inserted or reordered, or `prev` itself was.
    #[error("`prev` does not match the lines before it")]
    WrongPrev,
    /// The chain is consistent but is not the one the checkpoint names: the lines
    /// before it were rewritten and chained again.
    #[error("the checkpoint names another chain value than that of the lines before it")]
    ChainMismatch,
    #[error("invalid SLH-DSA signature")]
    BadSlhDsaSignature,
    #[error("invalid ML-DSA signature")]
    BadMlDsaSignature,
    #[error("the log was made with another SLH-DSA key")]
    WrongSlhDsaKey,
    #[error("the log was made with another ML-DSA key")]
    WrongMlDsaKey,
    /// The caller's [`ExpectedCheckpoint`] belongs to another log.
    #[error("the log id is not the one of the expected checkpoint")]
    UnexpectedLogId,
    /// The log ends before the expected checkpoint, or the line there is not one.
    #[error("the expected checkpoint at line {seq} is not in the log")]
    ExpectedCheckpointMissing { seq: u64 },
    /// The checkpoint there has valid signatures but covers other lines: the past was
    /// rewritten and signed again.
    #[error("the checkpoint covers other lines than the expected one")]
    UnexpectedCheckpointHead,
    /// The file does not end with a newline: what a crash during a write leaves.
    #[error("incomplete last line of {bytes} bytes")]
    IncompleteTail { bytes: usize },
}

/// A checkpoint of a log as it was kept outside the host, to compare the log with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpectedCheckpoint {
    pub log_id: [u8; 16],
    pub checkpoint: Checkpoint,
}

/// The first problem found; the verifier stops there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("line {line}: {kind}")]
pub struct Failure {
    /// Counted from 1.
    pub line: u64,
    pub kind: FailureKind,
}

/// What [`verify`] found. Everything but `failure` describes the lines before the
/// first failure. A log without a failure may still hold unsigned lines: only those
/// up to [`Report::covered_seq`] are vouched for by the keys.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Number of good lines, checkpoints and genesis included.
    pub lines: u64,
    /// Their length in bytes, newlines included.
    pub bytes: u64,
    /// Every checkpoint, in order; both signatures of each are valid.
    pub checkpoints: Vec<Checkpoint>,
    /// From the genesis line; `None` if there is no good one.
    pub log_id: Option<[u8; 16]>,
    /// Chain value after the last good line.
    pub head: Option<[u8; 48]>,
    pub failure: Option<Failure>,
}

impl Report {
    pub fn last_checkpoint(&self) -> Option<Checkpoint> {
        self.checkpoints.last().copied()
    }

    /// Sequence number of the last line covered by a valid checkpoint.
    pub fn covered_seq(&self) -> Option<u64> {
        self.last_checkpoint().map(|c| c.seq - 1)
    }

    /// Good lines after the last checkpoint: chained but not signed yet, so whoever can
    /// write the file could have written them.
    pub fn unsigned_lines(&self) -> u64 {
        self.lines - self.last_checkpoint().map_or(0, |c| c.seq)
    }

    pub(crate) fn add(&mut self, line: GoodLine) {
        self.lines += 1;
        self.bytes += line.bytes;
        self.log_id = Some(line.log_id);
        self.head = Some(line.head);
        self.checkpoints.extend(line.checkpoint);
    }
}

/// What a line that passed [`check_line`] adds to a [`Report`].
pub(crate) struct GoodLine {
    bytes: u64,
    log_id: LogId,
    head: Head,
    checkpoint: Option<Checkpoint>,
}

/// Reads a log and checks every line, the chain and every checkpoint, stopping at the
/// first failure. The only error is one of the reader. It never holds more than one
/// line of at most [`MAX_LINE_LEN`] bytes, its parsed form, and the checkpoints of the
/// report (about 60 bytes for each 69 KB of log).
///
/// A log cut at the end of a line is a shorter good log, and whoever has the signing
/// keys can sign another past: nothing in the file shows either. With `expected`, a
/// checkpoint kept outside the host, the log must also have that log id and, at that
/// sequence number, a valid checkpoint with that head.
pub fn verify(
    mut reader: impl BufRead,
    keys: &VerifyingKeys,
    expected: Option<&ExpectedCheckpoint>,
) -> io::Result<Report> {
    let mut report = Report::default();
    let mut line = Vec::new();
    loop {
        line.clear();
        let limit = MAX_LINE_LEN as u64 + 1;
        Read::take(&mut reader, limit).read_until(b'\n', &mut line)?;
        let result = if line.last() == Some(&b'\n') {
            line.pop();
            check_line(&line, &report, keys).and_then(|good| {
                check_expected(&good, report.lines + 1, expected)?;
                Ok(good)
            })
        } else if line.len() > MAX_LINE_LEN {
            Err(FailureKind::LineTooLong)
        } else if !line.is_empty() {
            Err(FailureKind::IncompleteTail { bytes: line.len() })
        } else if report.lines == 0 {
            Err(FailureKind::MissingGenesis)
        } else {
            match expected.map(|e| e.checkpoint.seq) {
                // The lines that are there were compared one by one.
                Some(seq) if !(1..=report.lines).contains(&seq) => {
                    Err(FailureKind::ExpectedCheckpointMissing { seq })
                }
                _ => return Ok(report),
            }
        };
        match result {
            Ok(good) => report.add(good),
            Err(kind) => {
                let line = report.lines + 1;
                report.failure = Some(Failure { line, kind });
                return Ok(report);
            }
        }
    }
}

/// Compares line number `seq`, already checked, with the caller's expectation.
fn check_expected(
    line: &GoodLine,
    seq: u64,
    expected: Option<&ExpectedCheckpoint>,
) -> Result<(), FailureKind> {
    let Some(expected) = expected else {
        return Ok(());
    };
    if line.log_id != expected.log_id {
        return Err(FailureKind::UnexpectedLogId);
    }
    if seq != expected.checkpoint.seq {
        return Ok(());
    }
    match line.checkpoint {
        None => Err(FailureKind::ExpectedCheckpointMissing { seq }),
        Some(found) if found.head != expected.checkpoint.head => {
            Err(FailureKind::UnexpectedCheckpointHead)
        }
        Some(_) => Ok(()),
    }
}

/// Checks `bytes`, a line without its newline, as the one after those `report`
/// describes.
pub(crate) fn check_line(
    bytes: &[u8],
    report: &Report,
    keys: &VerifyingKeys,
) -> Result<GoodLine, FailureKind> {
    use FailureKind as K;
    let line = parse_line::<Map<String, Value>>(bytes).ok_or(K::MalformedLine)?;
    let seq = report.lines + 1;
    let state = report.log_id.zip(report.head);
    if state.is_none() && line.kind != GENESIS {
        return Err(K::MissingGenesis);
    }
    if state.is_some() && line.kind == GENESIS {
        return Err(K::RepeatedGenesis);
    }
    if line.seq != seq {
        let (expected, found) = (seq, line.seq);
        return Err(K::Sequence { expected, found });
    }
    let (genesis, log_id, before) = match state {
        Some((log_id, head)) => (None, log_id, head),
        None => {
            let data = parse_line::<GenesisData>(bytes)
                .ok_or(K::MalformedLine)?
                .data;
            let log_id = unhex(&data.log_id)
                .and_then(|id| id.try_into().ok())
                .ok_or(K::MalformedLine)?;
            (Some(data), log_id, chain_start(&log_id))
        }
    };
    if line.prev != hex(&before) {
        return Err(K::WrongPrev);
    }
    if let Some(found) = genesis {
        let expected = genesis_data(&log_id, keys);
        if found.slh_dsa_key != expected.slh_dsa_key {
            return Err(K::WrongSlhDsaKey);
        }
        if found.ml_dsa_key != expected.ml_dsa_key {
            return Err(K::WrongMlDsaKey);
        }
    }
    let mut checkpoint = None;
    if line.kind == CHECKPOINT {
        check_checkpoint(bytes, &log_id, seq, &before, keys)?;
        checkpoint = Some(Checkpoint { seq, head: before });
    }
    if line.kind == RECOVERED {
        check_recovered(bytes).ok_or(K::MalformedLine)?;
    }
    Ok(GoodLine {
        bytes: bytes.len() as u64 + 1,
        log_id,
        head: chain_next(&before, bytes),
        checkpoint,
    })
}

/// The form of a `recovered` line; whether the saved file is there is not checked.
fn check_recovered(bytes: &[u8]) -> Option<()> {
    let data = parse_line::<RecoveredData>(bytes)?.data;
    let hash_len = unhex(&data.removed_sha384)?.len();
    (hash_len == size_of::<Head>() && data.saved_as.is_none() == (data.removed_bytes == 0))
        .then_some(())
}

fn check_checkpoint(
    bytes: &[u8],
    log_id: &LogId,
    seq: u64,
    before: &Head,
    keys: &VerifyingKeys,
) -> Result<(), FailureKind> {
    use FailureKind as K;
    let data = parse_line::<CheckpointData>(bytes)
        .ok_or(K::MalformedLine)?
        .data;
    let head = unhex(&data.head)
        .filter(|h| h.len() == before.len())
        .ok_or(K::MalformedLine)?;
    let slh = unhex(&data.slh_dsa)
        .and_then(|s| slh_dsa::Signature::<Sha2_256s>::try_from(&s[..]).ok())
        .map(Box::new)
        .ok_or(K::MalformedLine)?;
    let ml = unhex(&data.ml_dsa)
        .and_then(|s| sig::Signature::from_bytes(SignatureAlgorithm::MlDsa87, &s).ok())
        .ok_or(K::MalformedLine)?;
    if head != before {
        return Err(K::ChainMismatch);
    }
    let message = checkpoint_message(log_id, seq, before);
    keys.slh
        .0
        .try_verify_with_context(&message, CHECKPOINT_CONTEXT, &slh)
        .map_err(|_| K::BadSlhDsaSignature)?;
    sig::verify(&keys.ml, &message, ML_DSA_CONTEXT, &ml).map_err(|_| K::BadMlDsaSignature)
}

/// A summary for a person, with the limits of what the file alone can show.
impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (lines, checkpoints) = (self.lines, self.checkpoints.len());
        write!(f, "{lines} lines, {checkpoints} checkpoint(s), ")?;
        match self.failure {
            Some(failure) => writeln!(f, "then FAILED at {failure}")?,
            None => writeln!(f, "no failure")?,
        }
        match self.last_checkpoint() {
            Some(Checkpoint { seq, head }) => writeln!(
                f,
                "lines 1 to {} are covered by the checkpoint at line {seq}, head {}; \
                 {} line(s) after it are chained but not signed",
                seq - 1,
                hex(&head),
                self.unsigned_lines()
            )?,
            None => writeln!(f, "no checkpoint: nothing is signed")?,
        }
        write!(
            f,
            "A log cut right after a checkpoint, or replaced by an older copy, cannot be \
             told from a shorter one by the file alone: compare the last checkpoint \
             (sequence and head) with a copy witnessed outside this host."
        )
    }
}
