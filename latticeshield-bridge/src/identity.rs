//! Claves de largo plazo del bridge en formato v2 (`LSK2`, ML-DSA-65 o ML-DSA-87).
//!
//! El `ServerIdentity` se carga una vez al arrancar el bridge y se comparte
//! entre sesiones via `Arc`. Los archivos se leen y escriben solo con
//! `latticeshield_crypto::keyfile` (signing key 0600, verifying key 0644).
//!
//! Convencion de archivos:
//!   - `server.sk` — clave de firma    (0o600, secreta)
//!   - `server.vk` — clave de verificacion (0o644, publica — distribuir a clientes)
//!
//! El handshake sigue en protocolo v1 hasta T4.3c: los metodos `v1_*` dan las
//! claves v1 a traves del adaptador temporal (solo ML-DSA-65).
//! TODO(T4.3e): quitar los metodos `v1_*` con el protocolo v1.

use std::path::{Path, PathBuf};

use anyhow::Context;
use latticeshield_crypto::keyfile::{self, KeyFileError, KeyFileIoError};
use latticeshield_crypto::sig::{self, SigningKey, VerifyingKey};
use latticeshield_crypto::suite::SignatureAlgorithm;
use latticeshield_crypto::V1KeyError;

/// Comando que genera las claves del bridge (server.* y admin.*).
const BRIDGE_KEYGEN_HINT: &str =
    "latticeshield-bridge keygen <dir> (o latticeshield-bridge admin-keygen <dir> para admin.*)";
/// Comando que genera la clave del cliente.
const CLIENT_KEYGEN_HINT: &str = "latticeshield keygen client <dir>";

/// Parser de `--algorithm` (`ml-dsa-65` / `ml-dsa-87`) para `latticeshield-bridge` y
/// `latticeshield keygen`. El default sigue siendo ML-DSA-65 mientras el wire sea protocolo v1.
pub fn algorithm_value_parser() -> impl clap::builder::TypedValueParser<Value = SignatureAlgorithm>
{
    use clap::builder::TypedValueParser;
    clap::builder::PossibleValuesParser::new(
        SignatureAlgorithm::ALL.map(SignatureAlgorithm::cli_name),
    )
    .map(|s| {
        s.parse()
            .expect("possible values are the command-line names")
    })
}

/// Convierte un error de archivo de clave en un error para el operador; un archivo
/// sin el encabezado v2 nombra el comando que regenera la clave.
fn key_file_error(e: KeyFileIoError, keygen: &str) -> anyhow::Error {
    match e {
        KeyFileIoError::Format {
            reason: KeyFileError::BadMagic,
            ..
        } => anyhow::anyhow!("{e}; genera una clave nueva con: {keygen}"),
        e => e.into(),
    }
}

/// Genera un par de claves de `alg` y lo guarda en `dir/<stem>.sk` (0600) y
/// `dir/<stem>.vk` (0644). Devuelve la verifying key.
pub fn save_key_pair(
    dir: &Path,
    stem: &str,
    alg: SignatureAlgorithm,
) -> anyhow::Result<VerifyingKey> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("creando directorio {}", dir.display()))?;
    let (sk, vk) = sig::generate(alg, &mut rand_core::OsRng);
    keyfile::save_signing_key(&dir.join(format!("{stem}.sk")), &sk)?;
    keyfile::save_verifying_key(&dir.join(format!("{stem}.vk")), &vk)?;
    Ok(vk)
}

/// Par de claves de largo plazo del servidor.
///
/// Se crea una vez al arrancar via `ServerIdentity::load()` y se comparte
/// entre tareas de sesion como `Arc<ServerIdentity>`.
pub struct ServerIdentity {
    pub signing_key: SigningKey,
    /// Clave de verificacion publica. Se expone via vk-share y en el payload
    /// de registro del control plane. Se distribuye out-of-band a los clientes.
    pub verifying_key: VerifyingKey,
}

impl ServerIdentity {
    /// Carga el par de claves v2 desde `sk_path` y el `.vk` del mismo nombre.
    ///
    /// Falla si un archivo falta, no es un archivo de clave v2, el `.sk` es
    /// accesible por grupo u otros, o las dos claves no forman un par.
    pub fn load(sk_path: &Path) -> anyhow::Result<Self> {
        let signing_key = keyfile::load_signing_key(sk_path)
            .map_err(|e| key_file_error(e, BRIDGE_KEYGEN_HINT))?;
        let vk_path = vk_path_from(sk_path);
        let verifying_key = keyfile::load_verifying_key(&vk_path)
            .map_err(|e| key_file_error(e, BRIDGE_KEYGEN_HINT))?;
        if signing_key.verifying_key() != verifying_key {
            anyhow::bail!(
                "{} no corresponde a {}; regenera el par de claves con: {BRIDGE_KEYGEN_HINT}",
                vk_path.display(),
                sk_path.display()
            );
        }
        Ok(Self {
            signing_key,
            verifying_key,
        })
    }

    /// Genera un par de claves de `alg` en `dir/server.sk` y `dir/server.vk`
    /// e imprime las rutas, el algoritmo y la huella SHA-384 de la verifying key.
    pub fn generate_and_save(dir: &Path, alg: SignatureAlgorithm) -> anyhow::Result<()> {
        let vk = save_key_pair(dir, "server", alg)?;
        println!("Keypair generado exitosamente:");
        println!(
            "  Signing key:    {} (0600 — mantener SECRETO)",
            dir.join("server.sk").display()
        );
        println!(
            "  Verifying key:  {} (0644 — distribuir a clientes out-of-band)",
            dir.join("server.vk").display()
        );
        println!("  Algorithm:      {}", alg);
        println!("  Fingerprint:    SHA-384:{}", keyfile::fingerprint(&vk));
        Ok(())
    }

    /// Clave de firma v1 para el handshake v1 (adaptador temporal, solo ML-DSA-65).
    pub fn v1_signing_key(&self) -> Result<latticeshield_crypto::SigningKey, V1KeyError> {
        latticeshield_crypto::v1_signing_key(&self.signing_key)
    }
}

fn vk_path_from(sk_path: &Path) -> PathBuf {
    sk_path.with_extension("vk")
}

/// Clave de verificacion publica de un cliente para autenticacion mutua.
///
/// Se carga una vez al arrancar via `ClientVerifyingIdentity::load()` y se
/// comparte entre tareas de sesion como `Arc<ClientVerifyingIdentity>`.
#[derive(Debug)]
pub struct ClientVerifyingIdentity {
    pub verifying_key: VerifyingKey,
}

impl ClientVerifyingIdentity {
    /// Carga la verifying key v2 del cliente (`[auth].client_vk_path`).
    pub fn load(vk_path: &Path) -> anyhow::Result<Self> {
        let verifying_key = keyfile::load_verifying_key(vk_path)
            .map_err(|e| key_file_error(e, CLIENT_KEYGEN_HINT))?;
        Ok(Self { verifying_key })
    }

    /// Verifying key v1 para el handshake v1 (adaptador temporal, solo ML-DSA-65).
    pub fn v1_verifying_key(&self) -> Result<latticeshield_crypto::VerifyingKey, V1KeyError> {
        latticeshield_crypto::v1_verifying_key(&self.verifying_key)
    }
}

/// Clave de verificacion publica del control plane para el canal admin PQC.
#[derive(Debug)]
pub struct ControlPlaneVerifyingIdentity {
    pub verifying_key: VerifyingKey,
}

impl ControlPlaneVerifyingIdentity {
    /// Carga la verifying key v2 del control plane (`[admin].control_plane_vk_path`).
    pub fn load(vk_path: &Path) -> anyhow::Result<Self> {
        let verifying_key = keyfile::load_verifying_key(vk_path)
            .map_err(|e| key_file_error(e, BRIDGE_KEYGEN_HINT))?;
        Ok(Self { verifying_key })
    }

    /// Verifying key v1 para el handshake v1 (adaptador temporal, solo ML-DSA-65).
    pub fn v1_verifying_key(&self) -> Result<latticeshield_crypto::VerifyingKey, V1KeyError> {
        latticeshield_crypto::v1_verifying_key(&self.verifying_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    const ML65: SignatureAlgorithm = SignatureAlgorithm::MlDsa65;

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    fn write_mode(p: &Path, bytes: &[u8], mode: u32) {
        use std::io::Write;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(p)
            .unwrap()
            .write_all(bytes)
            .unwrap();
    }

    fn load_err(r: anyhow::Result<impl Sized>) -> String {
        format!("{:#}", r.map(|_| ()).unwrap_err())
    }

    // -------------------------------------------------------------------------
    // generate_and_save
    // -------------------------------------------------------------------------

    #[test]
    fn generate_writes_v2_files_with_modes_and_sizes() {
        for (alg, vk_len) in [(ML65, 1952), (SignatureAlgorithm::MlDsa87, 2592)] {
            let dir = tempfile::tempdir().unwrap();
            ServerIdentity::generate_and_save(dir.path(), alg).unwrap();
            let sk = std::fs::read(dir.path().join("server.sk")).unwrap();
            let vk = std::fs::read(dir.path().join("server.vk")).unwrap();
            assert_eq!(&sk[..4], b"LSK2");
            assert_eq!(&vk[..4], b"LSK2");
            assert_eq!(sk.len(), 38, "seed-form signing key file");
            assert_eq!(vk.len(), 6 + vk_len);
            assert_eq!(mode(&dir.path().join("server.sk")), 0o600);
            assert_eq!(mode(&dir.path().join("server.vk")), 0o644);
            let id = ServerIdentity::load(&dir.path().join("server.sk")).unwrap();
            assert_eq!(id.verifying_key.algorithm(), alg);
        }
    }

    // -------------------------------------------------------------------------
    // load
    // -------------------------------------------------------------------------

    #[test]
    fn load_roundtrip_ok_and_v1_adapter_for_ml_dsa_65() {
        let dir = tempfile::tempdir().unwrap();
        ServerIdentity::generate_and_save(dir.path(), ML65).unwrap();
        let id = ServerIdentity::load(&dir.path().join("server.sk")).unwrap();
        assert_eq!(id.signing_key.verifying_key(), id.verifying_key);
        assert!(id.v1_signing_key().is_ok());
    }

    #[test]
    fn ml_dsa_87_identity_has_no_v1_key() {
        let dir = tempfile::tempdir().unwrap();
        ServerIdentity::generate_and_save(dir.path(), SignatureAlgorithm::MlDsa87).unwrap();
        let id = ServerIdentity::load(&dir.path().join("server.sk")).unwrap();
        let err = id.v1_signing_key().map(|_| ()).unwrap_err().to_string();
        assert_eq!(
            err,
            "this build still speaks protocol v1, which needs an ML-DSA-65 key"
        );
        let vk = ClientVerifyingIdentity::load(&dir.path().join("server.vk")).unwrap();
        assert!(vk.v1_verifying_key().is_err());
    }

    #[test]
    fn load_fails_on_wrong_sk_permissions() {
        let dir = tempfile::tempdir().unwrap();
        ServerIdentity::generate_and_save(dir.path(), ML65).unwrap();
        let sk_path = dir.path().join("server.sk");
        let before = std::fs::read(&sk_path).unwrap();
        std::fs::set_permissions(&sk_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_err(ServerIdentity::load(&sk_path));
        assert!(err.contains("mode 644"), "{err}");
        assert!(err.contains("chmod 600"), "{err}");
        assert_eq!(std::fs::read(&sk_path).unwrap(), before, "file untouched");
        assert_eq!(mode(&sk_path), 0o644, "mode untouched");
    }

    #[test]
    fn load_fails_when_sk_missing() {
        let dir = tempfile::tempdir().unwrap();
        let err = load_err(ServerIdentity::load(&dir.path().join("server.sk")));
        assert!(err.contains("server.sk"), "{err}");
    }

    #[test]
    fn load_fails_when_vk_missing() {
        let dir = tempfile::tempdir().unwrap();
        ServerIdentity::generate_and_save(dir.path(), ML65).unwrap();
        std::fs::remove_file(dir.path().join("server.vk")).unwrap();
        let err = load_err(ServerIdentity::load(&dir.path().join("server.sk")));
        assert!(err.contains("server.vk"), "{err}");
    }

    #[test]
    fn load_fails_when_vk_belongs_to_another_key() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        ServerIdentity::generate_and_save(dir.path(), ML65).unwrap();
        ServerIdentity::generate_and_save(other.path(), ML65).unwrap();
        std::fs::copy(other.path().join("server.vk"), dir.path().join("server.vk")).unwrap();
        let err = load_err(ServerIdentity::load(&dir.path().join("server.sk")));
        assert!(err.contains("no corresponde a"), "{err}");
    }

    #[test]
    fn raw_v1_signing_key_file_is_refused_with_regenerate_message() {
        let dir = tempfile::tempdir().unwrap();
        let sk_path = dir.path().join("server.sk");
        write_mode(&sk_path, &[7u8; 4032], 0o600);
        write_mode(&dir.path().join("server.vk"), &[7u8; 1952], 0o644);
        let err = load_err(ServerIdentity::load(&sk_path));
        assert!(err.contains("server.sk"), "{err}");
        assert!(err.contains("missing header"), "{err}");
        assert!(err.contains("latticeshield-bridge keygen <dir>"), "{err}");
        assert_eq!(
            std::fs::read(&sk_path).unwrap().len(),
            4032,
            "file untouched"
        );
    }

    #[test]
    fn raw_v1_verifying_key_files_are_refused_with_regenerate_message() {
        let dir = tempfile::tempdir().unwrap();
        let vk_path = dir.path().join("client.vk");
        std::fs::write(&vk_path, [7u8; 1952]).unwrap();
        let err = load_err(ClientVerifyingIdentity::load(&vk_path));
        assert!(err.contains("missing header"), "{err}");
        assert!(err.contains("latticeshield keygen client <dir>"), "{err}");
        let err = load_err(ControlPlaneVerifyingIdentity::load(&vk_path));
        assert!(err.contains("missing header"), "{err}");
        assert!(
            err.contains("latticeshield-bridge admin-keygen <dir>"),
            "{err}"
        );
    }

    // -------------------------------------------------------------------------
    // ClientVerifyingIdentity / ControlPlaneVerifyingIdentity
    // -------------------------------------------------------------------------

    #[test]
    fn verifying_identities_load_v2_files_and_convert_to_v1() {
        let dir = tempfile::tempdir().unwrap();
        let vk = save_key_pair(dir.path(), "admin", ML65).unwrap();
        let path = dir.path().join("admin.vk");
        let c = ClientVerifyingIdentity::load(&path).unwrap();
        let cp = ControlPlaneVerifyingIdentity::load(&path).unwrap();
        assert_eq!(c.verifying_key, vk);
        assert_eq!(cp.verifying_key, vk);
        assert_eq!(c.v1_verifying_key().unwrap().to_bytes()[..], *vk.as_bytes());
        assert_eq!(
            cp.v1_verifying_key().unwrap().to_bytes()[..],
            *vk.as_bytes()
        );
        assert_eq!(mode(&dir.path().join("admin.sk")), 0o600);
        assert_eq!(mode(&path), 0o644);
    }

    #[test]
    fn verifying_identities_reject_missing_and_signing_key_files() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nonexistent.vk");
        assert!(load_err(ClientVerifyingIdentity::load(&missing)).contains("nonexistent.vk"));
        assert!(load_err(ControlPlaneVerifyingIdentity::load(&missing)).contains("nonexistent.vk"));
        save_key_pair(dir.path(), "admin", ML65).unwrap();
        let sk = dir.path().join("admin.sk");
        assert!(
            load_err(ClientVerifyingIdentity::load(&sk)).contains("expected a Verifying key file")
        );
    }

    #[test]
    fn truncated_and_over_long_signing_key_files_are_refused() {
        for len in [37usize, 39] {
            let dir = tempfile::tempdir().unwrap();
            ServerIdentity::generate_and_save(dir.path(), ML65).unwrap();
            let sk_path = dir.path().join("server.sk");
            let mut bytes = std::fs::read(&sk_path).unwrap();
            bytes.resize(len, 0);
            write_mode(&sk_path, &bytes, 0o600);
            let err = load_err(ServerIdentity::load(&sk_path));
            assert!(err.contains("server.sk"), "{len}: {err}");
        }
    }

    #[test]
    fn pair_mixing_ml_dsa_65_and_87_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        ServerIdentity::generate_and_save(dir.path(), ML65).unwrap();
        ServerIdentity::generate_and_save(other.path(), SignatureAlgorithm::MlDsa87).unwrap();
        std::fs::copy(other.path().join("server.vk"), dir.path().join("server.vk")).unwrap();
        assert!(ServerIdentity::load(&dir.path().join("server.sk")).is_err());
    }

    #[test]
    fn swapped_key_kinds_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        ServerIdentity::generate_and_save(dir.path(), ML65).unwrap();
        let sk_path = dir.path().join("server.sk");
        let vk_path = dir.path().join("server.vk");
        let (sk, vk) = (
            std::fs::read(&sk_path).unwrap(),
            std::fs::read(&vk_path).unwrap(),
        );
        write_mode(&sk_path, &vk, 0o600);
        write_mode(&vk_path, &sk, 0o644);
        let err = load_err(ServerIdentity::load(&sk_path));
        assert!(err.contains("server.sk"), "{err}");
        assert!(err.contains("expected a Signing key file"), "{err}");
    }
}
