use thiserror::Error;

#[derive(Debug, Error)]
pub enum Hx4fsError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("QOBJ error: {0}")]
    Qobj(#[from] pqc_qobj::QobjError),
    #[error("KEM error: {0}")]
    Kem(String),
    #[error("tamper detected: {0}")]
    Tamper(String),
    #[error("unlock failed")]
    UnlockFailed,
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl From<pqc_kem::error::KemError> for Hx4fsError {
    fn from(value: pqc_kem::error::KemError) -> Self {
        Self::Kem(value.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Hx4fsError>;
