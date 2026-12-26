//! Optional named recipient lookup against the live files.hx4.io directory.
//! Community use of hx4fs-oss does not require this path. Share still accepts a
//! local recipient public-key file.

use std::fs;
use std::path::Path;
use std::time::Duration;

use pqc_kem::types::KemPublicKey;
use serde::Deserialize;

use crate::error::{Hx4fsError, Result};
use crate::keys::public_key_from_bytes;

pub const DEFAULT_FILES_ORIGIN: &str = "https://files.hx4.io";
pub const DEFAULT_PURPOSE: &str = "hx4g-file-v1";
const VOL_PURPOSE: &str = "hx4fs-vol-v1";

#[derive(Debug, Deserialize)]
struct DirectoryRecord {
    qkey_pub_hex: String,
    status: Option<String>,
    purpose: Option<String>,
}

pub fn load_grant(path: &Path) -> Result<String> {
    let text = fs::read_to_string(path)?;
    let grant = text.trim().to_string();
    if !grant.starts_with("hx4_fs_") || grant.len() < 16 {
        return Err(Hx4fsError::InvalidInput(
            "grant file must contain a file-session grant".into(),
        ));
    }
    Ok(grant)
}

pub fn fetch_recipient_key(
    origin: &str,
    grant: &str,
    key_id: Option<&str>,
    handle: Option<&str>,
    purpose: &str,
) -> Result<KemPublicKey> {
    if purpose != DEFAULT_PURPOSE && purpose != VOL_PURPOSE {
        return Err(Hx4fsError::InvalidInput(
            "purpose must be hx4g-file-v1 or hx4fs-vol-v1".into(),
        ));
    }
    let origin = origin.trim_end_matches('/');
    if !(origin.starts_with("https://")
        || origin.starts_with("http://127.0.0.1")
        || origin.starts_with("http://localhost"))
    {
        return Err(Hx4fsError::InvalidInput(
            "files origin must be https, or loopback http for tests".into(),
        ));
    }
    let url = match (key_id, handle) {
        (Some(id), None) => {
            validate_token(id, "key_id")?;
            format!("{origin}/v1/directory/keys/{id}/public")
        }
        (None, Some(name)) => {
            validate_token(name, "handle")?;
            format!("{origin}/v1/directory/subjects/{name}/active?purpose={purpose}")
        }
        _ => {
            return Err(Hx4fsError::InvalidInput(
                "named lookup needs exactly one of key_id or handle".into(),
            ));
        }
    };
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(15))
        .build();
    let response = agent
        .get(&url)
        .set("Authorization", &format!("Bearer {grant}"))
        .set("Accept", "application/json")
        .call()
        .map_err(|err| Hx4fsError::InvalidInput(format!("directory lookup failed: {err}")))?;
    if response.status() != 200 {
        return Err(Hx4fsError::InvalidInput(format!(
            "directory lookup returned HTTP {}",
            response.status()
        )));
    }
    let record: DirectoryRecord = response
        .into_json()
        .map_err(|err| Hx4fsError::InvalidInput(format!("directory record is not JSON: {err}")))?;
    if let Some(status) = record.status.as_deref()
        && status != "active"
    {
        return Err(Hx4fsError::InvalidInput(format!(
            "directory key status is {status}"
        )));
    }
    if let Some(found) = record.purpose.as_deref()
        && found != purpose
        && key_id.is_none()
    {
        return Err(Hx4fsError::InvalidInput(
            "directory purpose does not match the requested purpose".into(),
        ));
    }
    let bytes = hex::decode(record.qkey_pub_hex.trim())
        .map_err(|_| Hx4fsError::InvalidInput("directory qkey_pub_hex is not valid hex".into()))?;
    public_key_from_bytes(bytes)
}

fn validate_token(value: &str, label: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err(Hx4fsError::InvalidInput(format!(
            "{label} contains unsupported characters"
        )));
    }
    Ok(())
}
