//! Error types for rustvipaccess

use thiserror::Error;

/// Result type alias using our Error type
pub type Result<T> = std::result::Result<T, Error>;

/// Errors that can occur during VIP Access operations
#[derive(Error, Debug)]
pub enum Error {
    /// HTTP request failed
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    /// XML parsing error
    #[error("XML parsing error: {0}")]
    XmlParse(#[from] quick_xml::DeError),

    /// XML encoding error
    #[error("XML encoding error: {0}")]
    XmlEncode(String),

    /// Invalid response from server
    #[error("Invalid server response: {0}")]
    InvalidResponse(String),

    /// Provisioning failed with server error
    #[error("Provisioning failed: {status} - {reason}")]
    ProvisioningFailed { status: String, reason: String },

    /// Cryptographic operation failed
    #[error("Cryptographic error: {0}")]
    Crypto(String),

    /// Invalid key length
    #[error("Invalid key length: expected {expected}, got {got}")]
    InvalidKeyLength { expected: usize, got: usize },

    /// Decryption failed
    #[error("Decryption failed: {0}")]
    Decryption(String),

    /// Invalid padding during decryption
    #[error("Invalid padding")]
    InvalidPadding,

    /// Base32 decoding error
    #[error("Base32 decode error: {0}")]
    Base32Decode(String),

    /// Base64 decoding error
    #[error("Base64 decode error: {0}")]
    Base64Decode(#[from] base64::DecodeError),

    /// Hex decoding error
    #[error("Hex decode error: {0}")]
    HexDecode(#[from] hex::FromHexError),

    /// Invalid credential format
    #[error("Invalid credential: {0}")]
    InvalidCredential(String),

    /// Time-related error
    #[error("Time error: {0}")]
    Time(String),

    /// IO error
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization/deserialization error
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl Error {
    /// Create a new provisioning failed error
    pub fn provisioning_failed(status: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::ProvisioningFailed {
            status: status.into(),
            reason: reason.into(),
        }
    }

    /// Create a new crypto error
    pub fn crypto(msg: impl Into<String>) -> Self {
        Self::Crypto(msg.into())
    }

    /// Create a new invalid response error
    pub fn invalid_response(msg: impl Into<String>) -> Self {
        Self::InvalidResponse(msg.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_display() {
        let err = Error::provisioning_failed("0001", "Invalid token");
        assert!(err.to_string().contains("Provisioning failed"));
        assert!(err.to_string().contains("0001"));
    }

    #[test]
    fn test_error_crypto() {
        let err = Error::crypto("AES decryption failed");
        assert!(err.to_string().contains("Cryptographic error"));
    }
}
