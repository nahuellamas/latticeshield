//! Protocol v2 suite registry (L21).
//!
//! This table is the single source of every per-suite size; later layers
//! (handshake, WASM, JavaScript SDK) read it instead of hard-coding lengths.

use thiserror::Error;

/// A v2 cipher suite. Exactly the two suites of L21; the wire carries the id
/// as a big-endian u16.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SuiteId {
    /// `0x0001`: X25519 + ML-KEM-768, ML-DSA-65, HKDF-SHA256 (opt-in).
    X25519MlKem768,
    /// `0x0002`: P-384 + ML-KEM-1024, ML-DSA-87, HKDF-SHA384 (default).
    P384MlKem1024,
}

/// Hash used by the suite for HKDF and the transcript.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HashAlgorithm {
    Sha256,
    Sha384,
}

/// Signature algorithm the suite requires from the peer's long-term key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    MlDsa65,
    MlDsa87,
}

/// Algorithms and encoded sizes (bytes) of one suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteParams {
    pub ecdh_public_key_len: usize,
    pub ecdh_shared_secret_len: usize,
    pub kem_encapsulation_key_len: usize,
    pub kem_ciphertext_len: usize,
    pub kem_shared_secret_len: usize,
    pub signature_len: usize,
    pub verifying_key_len: usize,
    pub hash_output_len: usize,
    pub hash: HashAlgorithm,
    pub signature: SignatureAlgorithm,
}

impl SignatureAlgorithm {
    /// Every known signature algorithm.
    pub const ALL: [SignatureAlgorithm; 2] =
        [SignatureAlgorithm::MlDsa65, SignatureAlgorithm::MlDsa87];

    /// Display name, used wherever an algorithm is printed or serialised.
    pub const fn name(self) -> &'static str {
        match self {
            SignatureAlgorithm::MlDsa65 => "ML-DSA-65",
            SignatureAlgorithm::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Command-line spelling (`--algorithm`), parsed back by `FromStr`.
    pub const fn cli_name(self) -> &'static str {
        match self {
            SignatureAlgorithm::MlDsa65 => "ml-dsa-65",
            SignatureAlgorithm::MlDsa87 => "ml-dsa-87",
        }
    }
}

impl std::fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// A command-line algorithm name that is not `ml-dsa-65` or `ml-dsa-87`.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("unknown signature algorithm '{0}' (expected ml-dsa-65 or ml-dsa-87)")]
pub struct UnknownSignatureAlgorithm(pub String);

impl std::str::FromStr for SignatureAlgorithm {
    type Err = UnknownSignatureAlgorithm;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|a| a.cli_name() == s)
            .ok_or_else(|| UnknownSignatureAlgorithm(s.to_string()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum SuiteError {
    #[error("unknown suite id 0x{0:04x}")]
    UnknownSuite(u16),
}

/// Suites a bridge accepts and a client offers unless configured otherwise.
pub const DEFAULT_ALLOWED_SUITES: [SuiteId; 1] = [SuiteId::P384MlKem1024];

const X25519_MLKEM768: SuiteParams = SuiteParams {
    ecdh_public_key_len: 32,
    ecdh_shared_secret_len: 32,
    kem_encapsulation_key_len: 1184,
    kem_ciphertext_len: 1088,
    kem_shared_secret_len: 32,
    signature_len: 3309,
    verifying_key_len: 1952,
    hash_output_len: 32,
    hash: HashAlgorithm::Sha256,
    signature: SignatureAlgorithm::MlDsa65,
};

const P384_MLKEM1024: SuiteParams = SuiteParams {
    // Uncompressed SEC1 point: 0x04 || x || y.
    ecdh_public_key_len: 97,
    // x-coordinate of the shared point.
    ecdh_shared_secret_len: 48,
    kem_encapsulation_key_len: 1568,
    kem_ciphertext_len: 1568,
    kem_shared_secret_len: 32,
    signature_len: 4627,
    verifying_key_len: 2592,
    hash_output_len: 48,
    hash: HashAlgorithm::Sha384,
    signature: SignatureAlgorithm::MlDsa87,
};

impl SuiteId {
    /// Every known suite, in wire id order.
    pub const ALL: [SuiteId; 2] = [SuiteId::X25519MlKem768, SuiteId::P384MlKem1024];

    pub const fn wire_id(self) -> u16 {
        match self {
            SuiteId::X25519MlKem768 => 0x0001,
            SuiteId::P384MlKem1024 => 0x0002,
        }
    }

    pub const fn to_wire_bytes(self) -> [u8; 2] {
        self.wire_id().to_be_bytes()
    }

    pub fn from_wire_id(id: u16) -> Result<Self, SuiteError> {
        Self::ALL
            .into_iter()
            .find(|s| s.wire_id() == id)
            .ok_or(SuiteError::UnknownSuite(id))
    }

    pub fn from_wire_bytes(bytes: [u8; 2]) -> Result<Self, SuiteError> {
        Self::from_wire_id(u16::from_be_bytes(bytes))
    }

    pub const fn params(self) -> &'static SuiteParams {
        match self {
            SuiteId::X25519MlKem768 => &X25519_MLKEM768,
            SuiteId::P384MlKem1024 => &P384_MLKEM1024,
        }
    }
}

impl SuiteId {
    /// Configuration spelling (`allowed_suites`, `suites`), parsed back by `FromStr`.
    pub const fn config_name(self) -> &'static str {
        match self {
            SuiteId::X25519MlKem768 => "x25519-mlkem768",
            SuiteId::P384MlKem1024 => "p384-mlkem1024",
        }
    }
}

impl std::fmt::Display for SuiteId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.config_name())
    }
}

/// A configuration suite name that is not `x25519-mlkem768` or `p384-mlkem1024`.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("unknown suite '{0}' (expected x25519-mlkem768 or p384-mlkem1024)")]
pub struct UnknownSuiteName(pub String);

impl std::str::FromStr for SuiteId {
    type Err = UnknownSuiteName;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|id| id.config_name() == s)
            .ok_or_else(|| UnknownSuiteName(s.to_string()))
    }
}

/// A configured suite list that cannot be used.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum SuiteListError {
    #[error("suite list is empty (expected at least one of x25519-mlkem768, p384-mlkem1024)")]
    Empty,
    #[error("suite '{0}' is listed more than once")]
    Duplicate(SuiteId),
    #[error(transparent)]
    Unknown(#[from] UnknownSuiteName),
}

/// Parses configured suite names, keeping their order.
pub fn parse_suite_list<I, S>(names: I) -> Result<Vec<SuiteId>, SuiteListError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut suites = Vec::new();
    for name in names {
        let suite: SuiteId = name.as_ref().parse()?;
        if suites.contains(&suite) {
            return Err(SuiteListError::Duplicate(suite));
        }
        suites.push(suite);
    }
    if suites.is_empty() {
        return Err(SuiteListError::Empty);
    }
    Ok(suites)
}

/// Suites whose signature algorithm is `algorithm`, in wire id order.
pub fn suites_for_algorithm(algorithm: SignatureAlgorithm) -> Vec<SuiteId> {
    SuiteId::ALL
        .into_iter()
        .filter(|s| s.params().signature == algorithm)
        .collect()
}
