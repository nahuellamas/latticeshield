//! `keygen release`, `release sign` and `release verify`: files and output only. The
//! signature and its file format are in `latticeshield_crypto::relsig`.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::anyhow;
use latticeshield_crypto::keyfile;
use latticeshield_crypto::relsig::{self, ReleaseSigError};
use latticeshield_crypto::suite::SignatureAlgorithm;
use rand_core::OsRng;

/// Largest file that is signed or verified (it is held in memory).
const MAX_FILE_LEN: u64 = 16 * 1024 * 1024;

pub fn keygen(dir: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)
        .map_err(|e| anyhow!("creating directory {}: {e}", dir.display()))?;
    let vk =
        latticeshield_bridge::identity::save_key_pair(dir, "release", SignatureAlgorithm::MlDsa87)?;
    println!("Release key pair generated:");
    println!(
        "  Signing key:    {} (0600, keep it offline)",
        dir.join("release.sk").display()
    );
    println!(
        "  Verifying key:  {} (0644, publish it)",
        dir.join("release.vk").display()
    );
    println!("  Algorithm:      {}", vk.algorithm());
    println!("  Fingerprint:    SHA-384:{}", keyfile::fingerprint(&vk));
    Ok(())
}

pub fn sign(sk_path: &Path, path: &Path, out: Option<PathBuf>, force: bool) -> anyhow::Result<()> {
    let out = out.unwrap_or_else(|| default_signature_path(path));
    crate::refuse_overwrite(Path::new(""), [&out], force)?;
    // `--force` is for an old signature: never destroy the key or the signed file.
    for input in [sk_path, path] {
        if matches!((out.canonicalize(), input.canonicalize()), (Ok(a), Ok(b)) if a == b) {
            anyhow::bail!(
                "--out {} is the input {}; nothing was written",
                out.display(),
                input.display()
            );
        }
    }
    let sk = keyfile::load_signing_key(sk_path).map_err(|e| {
        let e = e.into();
        latticeshield_client::identity::verifying_key_given_as_signing_key(sk_path, &e).unwrap_or(e)
    })?;
    let signature = relsig::sign(&sk, &read(path)?, &mut OsRng)
        .map_err(|e| anyhow!("{}: {e}", sk_path.display()))?;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .create_new(!force)
        .open(&out)
        .and_then(|mut f| f.write_all(&signature))
        .map_err(|e| anyhow!("writing {}: {e}", out.display()))?;
    println!("Signed:      {}", path.display());
    println!("Signature:   {}", out.display());
    println!(
        "Fingerprint: SHA-384:{}",
        keyfile::fingerprint(&sk.verifying_key())
    );
    Ok(())
}

pub fn verify(vk_path: &Path, path: &Path, sig: Option<PathBuf>) -> anyhow::Result<()> {
    let sig = sig.unwrap_or_else(|| default_signature_path(path));
    let vk = keyfile::load_verifying_key(vk_path)?;
    let signature = read(&sig)?;
    relsig::verify(&vk, &read(path)?, &signature).map_err(|e| {
        let at = match e {
            ReleaseSigError::UnsupportedKey(_) => vk_path,
            ReleaseSigError::Invalid => path,
            _ => &sig,
        };
        anyhow!("{}: {e}", at.display())
    })?;
    println!("Valid release signature");
    println!("File:        {}", path.display());
    println!("Signature:   {}", sig.display());
    println!("Fingerprint: SHA-384:{}", keyfile::fingerprint(&vk));
    Ok(())
}

/// `<path>.sig`.
fn default_signature_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".sig");
    name.into()
}

/// The exact bytes of the file at `path`, at most `MAX_FILE_LEN`.
fn read(path: &Path) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_FILE_LEN + 1).read_to_end(&mut bytes))
        .map_err(|e| anyhow!("{}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_FILE_LEN {
        anyhow::bail!("{}: larger than the 16 MiB limit", path.display());
    }
    Ok(bytes)
}
