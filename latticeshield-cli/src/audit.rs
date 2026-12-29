//! `keygen audit` and `audit verify`: files and output only. The log format and its
//! verifier are in `latticeshield_audit`.

use std::io::BufReader;
use std::path::Path;

use anyhow::anyhow;
use latticeshield_audit::keys::{self, SlhSigningKey, VerifyingKeys};
use latticeshield_audit::{ExpectedCheckpoint, FailureKind};
use latticeshield_crypto::keyfile;
use latticeshield_crypto::suite::SignatureAlgorithm;
use rand_core::OsRng;

pub const KEY_FILES: [&str; 4] = [
    "audit-slh.sk",
    "audit-slh.vk",
    "audit-mldsa.sk",
    "audit-mldsa.vk",
];

pub fn keygen(dir: &Path) -> anyhow::Result<()> {
    crate::release::create_key_dir(dir)?;
    let [slh_sk, slh_vk, ml_sk, ml_vk] = KEY_FILES.map(|name| dir.join(name));
    let slh = SlhSigningKey::generate(&mut OsRng);
    keys::save_signing_key(&slh_sk, &slh)?;
    keys::save_verifying_key(&slh_vk, &slh.verifying_key())?;
    let ml = latticeshield_bridge::identity::save_key_pair(
        dir,
        "audit-mldsa",
        SignatureAlgorithm::MlDsa87,
    )?;
    println!("Audit log key pairs generated:");
    for (name, sk, vk, algorithm, fingerprint) in [
        (
            "SLH-DSA",
            slh_sk,
            slh_vk,
            "SLH-DSA-SHA2-256s".to_string(),
            keys::fingerprint(&slh.verifying_key()),
        ),
        (
            "ML-DSA",
            ml_sk,
            ml_vk,
            ml.algorithm().to_string(),
            keyfile::fingerprint(&ml),
        ),
    ] {
        let line = |label: &str, value: String| println!("  {label:<23} {value}");
        line(
            &format!("{name} signing key:"),
            format!("{} (0600, keep it secret)", sk.display()),
        );
        line(
            &format!("{name} verifying key:"),
            format!("{} (0644, checks the log)", vk.display()),
        );
        line("Algorithm:", algorithm);
        line("Fingerprint:", format!("SHA-384:{fingerprint}"));
    }
    Ok(())
}

/// Reads only, and takes no lock: a writer may have the log open. Fails unless every line
/// is good, at least one checkpoint is there, and `expected` is one of them.
pub fn verify(
    slh_vk: &Path,
    ml_vk: &Path,
    log: &Path,
    expected: Option<&ExpectedCheckpoint>,
) -> anyhow::Result<()> {
    let slh = keys::load_verifying_key(slh_vk)?;
    let ml = keyfile::load_verifying_key(ml_vk)?;
    let keys = VerifyingKeys::new(slh, ml).map_err(|e| anyhow!("{}: {e}", ml_vk.display()))?;
    let report = crate::release::open_regular(log)
        .and_then(|file| latticeshield_audit::verify(BufReader::new(file), &keys, expected))
        .map_err(|e| anyhow!("{}: {e}", log.display()))?;
    if let Some(failure) = report.failure {
        let hint = match failure.kind {
            FailureKind::IncompleteTail { .. } => " (a crash, a cut, or a line being written right now: if the log is in use, check it again)",
            _ => "",
        };
        anyhow::bail!("{}: {failure}{hint}", log.display());
    }
    // A log without a failure has a genesis line, so only the checkpoint can be missing.
    let (Some(log_id), Some(last)) = (report.log_id, report.last_checkpoint()) else {
        let plural = if report.lines == 1 { "" } else { "s" };
        anyhow::bail!(
            "{}: valid but unsigned: {} line{plural} correctly chained and no checkpoint, so no signature proves who wrote the log",
            log.display(),
            report.lines
        );
    };
    println!("Valid audit log");
    println!("File:                 {}", log.display());
    println!("Log id:               {}", hex(&log_id));
    println!("Lines:                {}", report.lines);
    println!("Checkpoints:          {}", report.checkpoints.len());
    println!("Last checkpoint line: {}", last.seq);
    println!("Last checkpoint head: {}", hex(&last.head));
    println!(
        "Unsigned lines:       {} (after the last checkpoint, chained but not signed yet)",
        report.unsigned_lines()
    );
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Reads the hex value of an `--expect-*` option, `N` bytes long.
pub fn parse_hex<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    // Digits only: `from_str_radix` also takes a sign.
    if s.len() != 2 * N || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("expected {} hex digits", 2 * N));
    }
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(bytes)
}
