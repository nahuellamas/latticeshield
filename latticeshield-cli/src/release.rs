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
    // Without `--force` nothing exists at `out`.
    let dest = resolve_existing(&out)?;
    if is_key_file(&dest)? {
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
    write_atomic(&dest, &signature, force)?;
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

/// The file that `--force` replaces: `out`, or the file it points to when it is a symlink
/// (the link stays). Fails when that is not a regular file.
fn resolve_existing(out: &Path) -> anyhow::Result<PathBuf> {
    let refuse = |why| {
        anyhow!(
            "refusing to overwrite {}: {why}; nothing was written",
            out.display()
        )
    };
    let dest = if out.is_symlink() {
        out.canonicalize()
            .map_err(|_| refuse("it is a symlink that points to no file"))?
    } else {
        out.to_path_buf()
    };
    if dest.exists() && !dest.is_file() {
        return Err(refuse("it is not a regular file"));
    }
    Ok(dest)
}

/// Writes a new temporary file next to `dest` and moves it into place, as `keyfile` does
/// for keys (its helper is private): a failed write leaves the old file as it was. The
/// permission bits of a file that `force` replaces are kept.
fn write_atomic(dest: &Path, bytes: &[u8], force: bool) -> anyhow::Result<()> {
    let failed = |e: std::io::Error| anyhow!("writing {}: {e}", dest.display());
    let name = dest.file_name().ok_or_else(|| {
        failed(std::io::Error::new(
            ErrorKind::InvalidInput,
            "not a file path",
        ))
    })?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".tmp-{}-{nanos}", std::process::id()));
    let tmp = dest.with_file_name(tmp_name);
    let mut file = std::fs::File::create_new(&tmp).map_err(failed)?;
    let written = match dest.metadata() {
        Ok(old) if force => file.set_permissions(old.permissions()),
        _ => Ok(()),
    }
    .and_then(|()| file.write_all(bytes))
    .and_then(|()| file.sync_all());
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(failed(e));
    }
    publish(&tmp, dest, force)
}

/// Moves the finished `tmp` to `dest`. Without `force` it uses a hard link, which fails when
/// `dest` exists, so a file that appeared after the first check is not replaced either.
/// `tmp` is gone afterwards, also on failure.
fn publish(tmp: &Path, dest: &Path, force: bool) -> anyhow::Result<()> {
    let moved = if force {
        std::fs::rename(tmp, dest)
    } else {
        std::fs::hard_link(tmp, dest)
    };
    if !force || moved.is_err() {
        let _ = std::fs::remove_file(tmp);
    }
    match moved {
        Ok(()) => Ok(()),
        Err(e) if force => Err(anyhow!("writing {}: {e}", dest.display())),
        Err(e) => {
            crate::refuse_overwrite(Path::new(""), [dest], false)?;
            Err(anyhow!(
                "writing {}: {e} (creating a hard link; if this file system has none, use --force or --out on another one)",
                dest.display()
            ))
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A finished temporary file, and another file created at the destination after
    /// `sign` checked that nothing was there.
    fn late_destination() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let (tmp, dest) = (d.path().join(".x.sig.tmp"), d.path().join("x.sig"));
        std::fs::write(&tmp, b"signature").unwrap();
        std::fs::write(&dest, b"theirs").unwrap();
        (d, tmp, dest)
    }

    #[test]
    fn without_force_a_destination_that_appeared_late_is_kept() {
        let (_d, tmp, dest) = late_destination();
        let e = publish(&tmp, &dest, false).unwrap_err();
        assert_eq!(
            e.to_string(),
            format!(
                "refusing to overwrite {}; nothing was written (use --force to overwrite)",
                dest.display()
            )
        );
        assert_eq!(std::fs::read(&dest).unwrap(), b"theirs");
        assert!(!tmp.exists(), "temporary file left");
    }

    #[test]
    fn publish_moves_the_file_into_place() {
        for force in [true, false] {
            let (_d, tmp, dest) = late_destination();
            if !force {
                std::fs::remove_file(&dest).unwrap();
            }
            publish(&tmp, &dest, force).unwrap();
            assert_eq!(std::fs::read(&dest).unwrap(), b"signature");
            assert!(!tmp.exists(), "temporary file left");
        }
    }
}
