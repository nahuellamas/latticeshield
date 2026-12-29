//! The bytes of a log: lines, chain values and the signed checkpoint message.

use latticeshield_crypto::keyfile;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};

use crate::keys::{self, VerifyingKeys};

/// FIPS 205 context of the SLH-DSA checkpoint signature, and the prefix of the chain
/// start and of the checkpoint message.
pub const CHECKPOINT_CONTEXT: &[u8] = b"latticeshield-audit-v1";
/// FIPS 204 context of the ML-DSA-87 checkpoint signature.
pub const ML_DSA_CONTEXT: &[u8] = b"latticeshield-v2-audit";
/// Longest line, without its newline, that the verifier accepts and the writer writes.
/// A checkpoint line takes about 69 KB.
pub const MAX_LINE_LEN: usize = 128 * 1024;
/// Kind of the first line.
pub const GENESIS: &str = "genesis";
/// Kind of the lines that hold a signed checkpoint.
pub const CHECKPOINT: &str = "checkpoint";
/// Kind of the line that records a recovery.
pub const RECOVERED: &str = "recovered";

pub(crate) type Head = [u8; 48];
pub(crate) type LogId = [u8; 16];

/// A signed point of a log: what to hand to a witness outside the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// Sequence number of the checkpoint line; it covers every line before it.
    pub seq: u64,
    /// Chain value after the line before the checkpoint.
    pub head: [u8; 48],
}

/// One line. The field order is the one written.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Line<D> {
    pub seq: u64,
    pub ts: String,
    pub kind: String,
    pub data: D,
    pub prev: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GenesisData {
    pub log_id: String,
    pub slh_dsa_key: String,
    pub ml_dsa_key: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CheckpointData {
    pub head: String,
    pub slh_dsa: String,
    pub ml_dsa: String,
}

/// What a recovery removed.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecoveredData {
    pub removed_bytes: u64,
    pub removed_sha384: String,
    /// Name of the file, next to the log, that holds the removed bytes; `null` if and
    /// only if there were none. `deserialize_with` makes the field mandatory.
    #[serde(deserialize_with = "Option::deserialize")]
    pub saved_as: Option<String>,
}

/// Parses one line without its newline; `None` if it is malformed.
pub(crate) fn parse_line<D: DeserializeOwned>(bytes: &[u8]) -> Option<Line<D>> {
    // serde also reads a struct from a JSON array.
    if bytes.first() != Some(&b'{') {
        return None;
    }
    let line: Line<D> = serde_json::from_slice(bytes).ok()?;
    is_utc_timestamp(&line.ts).then_some(line)
}

/// RFC 3339 in UTC, written `YYYY-MM-DDThh:mm:ss[.fraction]Z`. Field ranges are
/// checked, the length of each month is not.
pub(crate) fn is_utc_timestamp(ts: &str) -> bool {
    let Some((date_time, rest)) = ts.as_bytes().split_at_checked(19) else {
        return false;
    };
    let shape = date_time.iter().zip(b"0000-00-00T00:00:00");
    if !shape.into_iter().all(|(c, s)| match s {
        b'0' => c.is_ascii_digit(),
        s => c == s,
    }) {
        return false;
    }
    let field = |at: usize| (date_time[at] - b'0') * 10 + (date_time[at + 1] - b'0');
    let fraction = match rest {
        [b'Z'] => true,
        [b'.', digits @ .., b'Z'] => !digits.is_empty() && digits.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    fraction
        && (1..=12).contains(&field(5))
        && (1..=31).contains(&field(8))
        && field(11) < 24
        && field(14) < 60
        && field(17) <= 60 // a leap second
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| [b >> 4, b & 15])
        .map(|d| char::from(DIGITS[usize::from(d)]))
        .collect()
}

/// Lower-case hex only, so a value has one spelling.
pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let digits = s.as_bytes();
    (0..digits.len())
        .step_by(2)
        .map(|i| Some(digit(digits[i])? << 4 | digit(digits[i + 1])?))
        .collect()
}

pub(crate) fn chain_start(log_id: &LogId) -> Head {
    chain_next(CHECKPOINT_CONTEXT, log_id)
}

/// `SHA-384(before || line)`.
pub(crate) fn chain_next(before: &[u8], line: &[u8]) -> Head {
    Sha384::new()
        .chain_update(before)
        .chain_update(line)
        .finalize()
        .into()
}

pub(crate) fn genesis_data(log_id: &LogId, keys: &VerifyingKeys) -> GenesisData {
    GenesisData {
        log_id: hex(log_id),
        slh_dsa_key: keys::fingerprint(&keys.slh),
        ml_dsa_key: keyfile::fingerprint(&keys.ml),
    }
}

/// `"latticeshield-audit-v1" || log_id || seq u64 BE || head`; `seq` is the one of the
/// checkpoint line.
pub(crate) fn checkpoint_message(log_id: &LogId, seq: u64, head: &Head) -> Vec<u8> {
    [CHECKPOINT_CONTEXT, log_id, &seq.to_be_bytes(), head].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unhex_reads_only_whole_lower_case_bytes() {
        assert_eq!(unhex(""), Some(vec![]));
        assert_eq!(unhex("00ff1a"), Some(vec![0x00, 0xff, 0x1a]));
        // Odd length, upper case, the neighbours of the digit ranges, not ASCII: two
        // bytes, so the length is even.
        for bad in ["a", "abc", "A0", "0A", "/0", "0:", "`0", "0g", "é", "0é0"] {
            assert_eq!(unhex(bad), None, "{bad:?}");
        }
        // Every byte value, and the longest value in a log: an SLH-DSA signature.
        let longest: Vec<u8> = (0..=255).cycle().take(29_792).collect();
        assert_eq!(unhex(&hex(&longest)), Some(longest));
    }
}
