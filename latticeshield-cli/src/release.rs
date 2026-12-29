//! `keygen release`, `release sign` and `release verify`: files and output only. The
//! signature and its file format are in `latticeshield_crypto::relsig`.

use std::io::{ErrorKind, Read, Write};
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

pub fn sign(
    sk_path: &Path,
    path: &Path,
    tag: &str,
    out: Option<PathBuf>,
    force: bool,
) -> anyhow::Result<()> {
    let out = out.unwrap_or_else(|| default_signature_path(path));
    crate::refuse_overwrite(Path::new(""), [&out], force)?;
    // `--force` is for an old signature: never destroy the key or the signed file.
    for input in [sk_path, path] {
        if same_file(&out, input) {
            anyhow::bail!(
                "--out {} is the input {}; nothing was written",
                out.display(),
                input.display()
            );
        }
    }
    if is_key_file(&out)? {
        anyhow::bail!(
            "refusing to overwrite {}: it is a LatticeShield key file; nothing was written",
            out.display()
        );
    }
    let sk = keyfile::load_signing_key(sk_path).map_err(|e| {
        let e = e.into();
        latticeshield_client::identity::verifying_key_given_as_signing_key(sk_path, &e).unwrap_or(e)
    })?;
    let signature = relsig::sign(&sk, tag, &read(path)?, &mut OsRng).map_err(|e| {
        let at = match e {
            ReleaseSigError::InvalidTag => Path::new("--tag"),
            _ => sk_path,
        };
        anyhow!("{}: {e}", at.display())
    })?;
    write_atomic(&out, &signature).map_err(|e| anyhow!("writing {}: {e}", out.display()))?;
    println!("Signed:      {}", path.display());
    println!("Signature:   {}", out.display());
    println!("Release:     {tag}");
    println!(
        "Fingerprint: SHA-384:{}",
        keyfile::fingerprint(&sk.verifying_key())
    );
    Ok(())
}

pub fn verify(vk_path: &Path, path: &Path, tag: &str, sig: Option<PathBuf>) -> anyhow::Result<()> {
    let sig = sig.unwrap_or_else(|| default_signature_path(path));
    let vk = keyfile::load_verifying_key(vk_path)?;
    let signature = read(&sig)?;
    relsig::verify(&vk, tag, &read(path)?, &signature).map_err(|e| {
        let at = match e {
            ReleaseSigError::InvalidTag => Path::new("--tag"),
            ReleaseSigError::UnsupportedKey(_) => vk_path,
            ReleaseSigError::Invalid => path,
            _ => &sig,
        };
        anyhow!("{}: {e}", at.display())
    })?;
    println!("Valid release signature");
    println!("File:        {}", path.display());
    println!("Signature:   {}", sig.display());
    println!("Release:     {tag}");
    println!("Fingerprint: SHA-384:{}", keyfile::fingerprint(&vk));
    Ok(())
}

/// `<path>.sig`.
fn default_signature_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".sig");
    name.into()
}

/// Whether both paths name one existing file, through any symlink or hard link.
fn same_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    if let (Ok(a), Ok(b)) = (a.metadata(), b.metadata()) {
        use std::os::unix::fs::MetadataExt;
        if (a.dev(), a.ino()) == (b.dev(), b.ino()) {
            return true;
        }
    }
    matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

/// Whether `path` is an existing file that starts as an `LSK2` key file does.
fn is_key_file(path: &Path) -> anyhow::Result<bool> {
    if !path.is_file() {
        return Ok(false);
    }
    let mut start = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(keyfile::MAGIC.len() as u64).read_to_end(&mut start))
        .map_err(|e| anyhow!("{}: {e}", path.display()))?;
    Ok(start == keyfile::MAGIC)
}

/// Writes a new temporary file next to `path` and renames it over `path`, as `keyfile`
/// does for keys (its helper is private): a failed write leaves the old file as it was.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::new(ErrorKind::InvalidInput, "not a file path"))?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".tmp-{}-{nanos}", std::process::id()));
    let tmp = path.with_file_name(tmp_name);
    let mut file = std::fs::File::create_new(&tmp)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&tmp, path))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
}

/// The exact bytes of the regular file at `path`, at most `MAX_FILE_LEN`.
fn read(path: &Path) -> anyhow::Result<Vec<u8>> {
    let not_regular = || std::io::Error::new(ErrorKind::InvalidInput, "not a regular file");
    let mut bytes = Vec::new();
    // Checked before opening, because opening a FIFO without a writer waits, and again
    // on the opened file.
    path.metadata()
        .and_then(|m| m.is_file().then_some(()).ok_or_else(not_regular))
        .and_then(|()| std::fs::File::open(path))
        .and_then(|f| {
            if !f.metadata()?.is_file() {
                return Err(not_regular());
            }
            f.take(MAX_FILE_LEN + 1).read_to_end(&mut bytes)
        })
        .map_err(|e| anyhow!("{}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_FILE_LEN {
        anyhow::bail!("{}: larger than the 16 MiB limit", path.display());
    }
    Ok(bytes)
}
