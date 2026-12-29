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

/// Creates the directory of new keys if it is absent.
pub fn create_key_dir(dir: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| anyhow!("creating directory {}: {e}", dir.display()))
}

pub fn keygen(dir: &Path) -> anyhow::Result<()> {
    create_key_dir(dir)?;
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

/// Whether `path` is an existing file that starts as an `LSK2` or `LSA1` key file does.
fn is_key_file(path: &Path) -> anyhow::Result<bool> {
    let start = file_start(path)?;
    Ok(start == keyfile::MAGIC || start == latticeshield_audit::keys::MAGIC)
}

/// The first bytes of a regular file, as many as the magic of a key file; none for
/// anything else.
pub fn file_start(path: &Path) -> anyhow::Result<Vec<u8>> {
    let mut start = Vec::new();
    if !path.is_file() {
        return Ok(start);
    }
    std::fs::File::open(path)
        .and_then(|f| f.take(keyfile::MAGIC.len() as u64).read_to_end(&mut start))
        .map_err(|e| anyhow!("{}: {e}", path.display()))?;
    Ok(start)
}

/// The file that `--force` replaces: `out`, or the file it points to when it is a symlink
/// (the link stays). Fails when that is not a regular file.
fn resolve_existing(out: &Path) -> anyhow::Result<PathBuf> {
    let refuse = |why: String| {
        anyhow!(
            "refusing to overwrite {}: {why}; nothing was written",
            out.display()
        )
    };
    let dest = if out.is_symlink() {
        out.canonicalize().map_err(|e| match e.kind() {
            ErrorKind::NotFound => refuse("it is a symlink that points to no file".into()),
            _ => refuse(e.to_string()),
        })?
    } else {
        out.to_path_buf()
    };
    if dest.exists() && !dest.is_file() {
        return Err(refuse("it is not a regular file".into()));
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
    publish(&tmp, dest, bytes, force, std::fs::hard_link)
}

/// Moves the finished `tmp`, which holds `bytes`, to `dest`. Without `force` it uses a hard
/// link, which fails when `dest` exists, so a file that appeared after the first check is not
/// replaced either. `tmp` is gone afterwards, also on failure.
fn publish<'a>(
    tmp: &'a Path,
    dest: &'a Path,
    bytes: &[u8],
    force: bool,
    hard_link: impl FnOnce(&'a Path, &'a Path) -> std::io::Result<()>,
) -> anyhow::Result<()> {
    let moved = if force {
        std::fs::rename(tmp, dest)
    } else {
        match hard_link(tmp, dest) {
            // The error of a file system without hard links (FAT, exFAT) depends on the
            // system. Creating `dest` keeps an existing file too, whatever the error was.
            Err(e) if e.kind() != ErrorKind::AlreadyExists => write_new(dest, bytes),
            result => result,
        }
    };
    if !force || moved.is_err() {
        let _ = std::fs::remove_file(tmp);
    }
    moved.map_err(|e| {
        if !force && e.kind() == ErrorKind::AlreadyExists {
            if let Err(refused) = crate::refuse_overwrite(Path::new(""), [dest], false) {
                return refused;
            }
        }
        anyhow!("writing {}: {e}", dest.display())
    })
}

/// Writes `bytes` to `dest`, which must not exist, and removes it if that fails.
fn write_new(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::File::create_new(dest)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    if written.is_err() {
        let _ = std::fs::remove_file(dest);
    }
    written
}

/// Opens a regular file for reading; anything else is an error.
pub fn open_regular(path: &Path) -> std::io::Result<std::fs::File> {
    let not_regular = || std::io::Error::new(ErrorKind::InvalidInput, "not a regular file");
    // Checked before opening, because opening a FIFO without a writer waits, and again
    // on the opened file.
    if !path.metadata()?.is_file() {
        return Err(not_regular());
    }
    let file = std::fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(not_regular());
    }
    Ok(file)
}

/// The exact bytes of the regular file at `path`, at most `MAX_FILE_LEN`.
fn read(path: &Path) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_regular(path)
        .and_then(|f| f.take(MAX_FILE_LEN + 1).read_to_end(&mut bytes))
        .map_err(|e| anyhow!("{}: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_FILE_LEN {
        anyhow::bail!("{}: larger than the 16 MiB limit", path.display());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::hard_link;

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
        let e = publish(&tmp, &dest, b"signature", false, hard_link).unwrap_err();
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
            publish(&tmp, &dest, b"signature", force, hard_link).unwrap();
            assert_eq!(std::fs::read(&dest).unwrap(), b"signature");
            assert!(!tmp.exists(), "temporary file left");
        }
    }

    /// What `hard_link` returns on FAT and exFAT: the first on macOS, the second on Linux.
    const NO_HARD_LINKS: [ErrorKind; 2] = [ErrorKind::Unsupported, ErrorKind::PermissionDenied];

    #[test]
    fn without_hard_links_the_signature_is_still_written() {
        for kind in NO_HARD_LINKS {
            let (_d, tmp, dest) = late_destination();
            std::fs::remove_file(&dest).unwrap();
            publish(&tmp, &dest, b"signature", false, |_, _| Err(kind.into())).unwrap();
            assert_eq!(std::fs::read(&dest).unwrap(), b"signature");
            assert!(!tmp.exists(), "temporary file left");
        }
    }

    #[test]
    fn without_hard_links_an_existing_file_is_still_kept() {
        for kind in NO_HARD_LINKS {
            let (d, tmp, dest) = late_destination();
            let e = publish(&tmp, &dest, b"signature", false, |_, _| Err(kind.into())).unwrap_err();
            assert_eq!(
                e.to_string(),
                format!(
                    "refusing to overwrite {}; nothing was written (use --force to overwrite)",
                    dest.display()
                )
            );
            assert_eq!(std::fs::read(&dest).unwrap(), b"theirs");
            // Not through a symlink either.
            std::fs::write(&tmp, b"signature").unwrap();
            std::fs::remove_file(&dest).unwrap();
            let target = d.path().join("target");
            std::os::unix::fs::symlink(&target, &dest).unwrap();
            publish(&tmp, &dest, b"signature", false, |_, _| Err(kind.into())).unwrap_err();
            assert!(!target.exists());
            assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 1);
        }
    }

    const FULL_DIR: &str = "LS_CLI_TEST_FULL_DIR";

    /// Not a test: what the process with a file size limit does.
    #[test]
    #[ignore = "run by the next test"]
    fn full_disk_child() {
        let Some(dir) = std::env::var_os(FULL_DIR) else {
            return;
        };
        let (tmp, dest) = (Path::new(&dir).join("tmp"), Path::new(&dir).join("x.sig"));
        let bytes = [7; 4096];
        let none = |_: &Path, _: &Path| Err(ErrorKind::Unsupported.into());
        let e = publish(&tmp, &dest, &bytes, false, none).unwrap_err();
        let start = format!("writing {}: ", dest.display());
        assert!(e.to_string().starts_with(&start), "{e}");
    }

    /// The limit, one block of 512 or 1024 bytes, needs a process of its own.
    #[test]
    fn without_hard_links_a_failed_write_leaves_nothing() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("tmp"), b"").unwrap();
        let out = std::process::Command::new("sh")
            .args(["-c", "trap '' XFSZ; ulimit -f 1; exec \"$0\" \"$@\""])
            .arg(std::env::current_exe().unwrap())
            .args(["full_disk_child", "--ignored"])
            .env(FULL_DIR, d.path())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{stdout}");
        assert!(stdout.contains("1 passed"), "{stdout}");
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 0);
    }
}
