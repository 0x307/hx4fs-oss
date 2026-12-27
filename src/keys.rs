use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use pqc_kem::fips203::MlKem1024Keypair;
use pqc_kem::types::{KemAlgorithm, KemPublicKey};
use rand::rngs::OsRng;
use sha3::{Digest, Sha3_256};
use zeroize::Zeroize;

use crate::error::{Hx4fsError, Result};

pub const ML_KEM_1024_PK_BYTES: usize = 1568;
pub const ML_KEM_1024_SK_SEED_BYTES: usize = 64;

pub fn generate_keypair() -> Result<MlKem1024Keypair> {
    MlKem1024Keypair::generate(&mut OsRng).map_err(|e| Hx4fsError::Kem(e.to_string()))
}

pub fn write_keypair(pk_path: &Path, sk_path: &Path, keypair: &MlKem1024Keypair) -> Result<()> {
    let pk = keypair.public_key();
    fs::write(pk_path, &pk.bytes)?;
    let sk = keypair.try_secret_key()?;
    write_secret(sk_path, sk.as_bytes())
}

/// Restrict the file to its owner before any key bytes reach it.
fn write_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    restrict_secret_key_permissions(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn restrict_secret_key_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

pub fn load_public_key(path: &Path) -> Result<KemPublicKey> {
    let bytes = read_key_bytes(path, ML_KEM_1024_PK_BYTES)?;
    public_key_from_bytes(bytes)
}

pub fn public_key_from_bytes(bytes: Vec<u8>) -> Result<KemPublicKey> {
    if bytes.len() != ML_KEM_1024_PK_BYTES {
        return Err(Hx4fsError::InvalidInput(format!(
            "ML-KEM-1024 public key must be {} bytes, got {}",
            ML_KEM_1024_PK_BYTES,
            bytes.len()
        )));
    }
    Ok(KemPublicKey::new(KemAlgorithm::MlKem1024, bytes))
}

/// `sha3-256:` plus the hex SHA3-256 of the public-key bytes, the form files.hx4.io uses.
pub fn public_key_fingerprint(key: &KemPublicKey) -> String {
    format!("sha3-256:{}", hex::encode(Sha3_256::digest(&key.bytes)))
}

/// Refuse a looked-up key unless it matches the fingerprint the recipient gave the caller.
pub fn check_fingerprint(key: &KemPublicKey, expected: Option<&str>) -> Result<()> {
    let actual = public_key_fingerprint(key);
    match expected {
        Some(expected) if expected.trim().eq_ignore_ascii_case(&actual) => Ok(()),
        Some(_) => Err(Hx4fsError::InvalidInput(format!(
            "recipient key fingerprint does not match; the directory returned {actual}"
        ))),
        None => Err(Hx4fsError::InvalidInput(format!(
            "named lookup needs --recipient-fingerprint; the directory returned {actual}. \
             Confirm it with the recipient over another channel, then run share again"
        ))),
    }
}

pub fn load_secret_key(path: &Path) -> Result<MlKem1024Keypair> {
    let bytes = read_key_bytes(path, ML_KEM_1024_SK_SEED_BYTES)?;
    MlKem1024Keypair::from_secret_key_bytes(&bytes).map_err(|e| Hx4fsError::Kem(e.to_string()))
}

fn read_key_bytes(path: &Path, expected_len: usize) -> Result<Vec<u8>> {
    let raw = fs::read(path)?;
    let bytes = if raw.len() == expected_len {
        raw
    } else {
        let text = String::from_utf8(raw).map_err(|_| {
            Hx4fsError::InvalidInput(format!(
                "{} is not a raw {}-byte key or hex encoding",
                path.display(),
                expected_len
            ))
        })?;
        hex::decode(text.trim()).map_err(|_| {
            Hx4fsError::InvalidInput(format!("{} is not valid hex key material", path.display()))
        })?
    };
    if bytes.len() != expected_len {
        return Err(Hx4fsError::InvalidInput(format!(
            "{} must be {} bytes, got {}",
            path.display(),
            expected_len,
            bytes.len()
        )));
    }
    Ok(bytes)
}

pub fn zeroize_file_bytes(bytes: &mut [u8]) {
    bytes.zeroize();
}
