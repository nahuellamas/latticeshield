#![allow(dead_code)]
//! Keys, the OpenSSL-made log and scratch directories shared by the tests.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use latticeshield_audit::keys::{
    decode_signing_key, encode_signing_key, SigningKeys, SlhSigningKey, VerifyingKeys,
};
use latticeshield_crypto::sig;
use latticeshield_crypto::suite::SignatureAlgorithm;
use rand_core::{CryptoRng, RngCore};

/// A log made without this crate (`vectors/audit_log.py`): genesis, two events, a
/// checkpoint signed by OpenSSL with the two keys below, one event.
pub const OPENSSL_LOG: &[u8] = include_bytes!("../vectors/openssl_log.jsonl");
/// Line number of its checkpoint, and its number of lines.
pub const CHECKPOINT_LINE: u64 = 4;
pub const LINES: u64 = 5;
/// Same constants as `vectors/audit_log.py`.
pub const ML_SEED: [u8; 32] = [0x54; 32];

/// "Random" bytes taken from a list.
pub struct Seeds(Vec<u8>);

impl RngCore for Seeds {
    fn next_u32(&mut self) -> u32 {
        unimplemented!()
    }
    fn next_u64(&mut self) -> u64 {
        unimplemented!()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let rest = self.0.split_off(dest.len());
        dest.copy_from_slice(&self.0);
        self.0 = rest;
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for Seeds {}

impl Seeds {
    /// What generates the SLH-DSA key of `OPENSSL_LOG`.
    pub fn of_openssl_log() -> Self {
        Self([[0x51; 32], [0x52; 32], [0x53; 32]].concat())
    }
}

/// A generator whose output depends only on how many bytes were taken before.
#[derive(Clone, Default)]
pub struct Counting(pub usize);

impl RngCore for Counting {
    fn next_u32(&mut self) -> u32 {
        unimplemented!()
    }
    fn next_u64(&mut self) -> u64 {
        unimplemented!()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            *b = (self.0 * 167 + 13) as u8;
            self.0 += 1;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for Counting {}

/// The SLH-DSA key of `OPENSSL_LOG`, generated once per test binary.
pub fn slh_key() -> &'static SlhSigningKey {
    static KEY: OnceLock<SlhSigningKey> = OnceLock::new();
    KEY.get_or_init(|| SlhSigningKey::generate(&mut Seeds::of_openssl_log()))
}

pub fn ml_key() -> sig::SigningKey {
    sig::SigningKey::from_seed(SignatureAlgorithm::MlDsa87, &ML_SEED).unwrap()
}

pub fn public_keys() -> VerifyingKeys {
    VerifyingKeys::new(slh_key().verifying_key(), ml_key().verifying_key()).unwrap()
}

/// The keys of `OPENSSL_LOG`, shared by the tests of a binary.
pub fn signing_keys() -> Arc<SigningKeys> {
    static KEYS: OnceLock<Arc<SigningKeys>> = OnceLock::new();
    let keys = KEYS.get_or_init(|| {
        let slh = decode_signing_key(&encode_signing_key(slh_key())).unwrap();
        Arc::new(SigningKeys::new(slh, ml_key()).unwrap())
    });
    keys.clone()
}

/// Writes a file only its owner can write, whatever the umask: the writer refuses others.
#[cfg(unix)]
pub fn write_private(path: &Path, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// Fresh scratch directory under the system temp dir, removed on drop.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("ls-audit-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    pub fn entries(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
