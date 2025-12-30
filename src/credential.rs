//! VIP Access credential storage and management

use serde::{Deserialize, Serialize};

use crate::{totp, DEFAULT_DIGITS, DEFAULT_PERIOD};

/// A VIP Access credential containing the token ID and shared secret
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credential {
    /// The unique token identifier (e.g., "VSST12345678")
    pub id: String,

    /// The shared secret in raw bytes (typically 20 bytes for HMAC-SHA1)
    #[serde(with = "hex_serde")]
    pub secret: Vec<u8>,

    /// Token expiration date (if any)
    pub expiry: Option<String>,

    /// TOTP period in seconds (default: 30)
    #[serde(default = "default_period")]
    pub period: u64,

    /// Number of OTP digits (default: 6)
    #[serde(default = "default_digits")]
    pub digits: u32,
}

fn default_period() -> u64 {
    DEFAULT_PERIOD
}

fn default_digits() -> u32 {
    DEFAULT_DIGITS
}

mod hex_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        hex::decode(&s).map_err(serde::de::Error::custom)
    }
}

impl Credential {
    /// Create a new credential from raw components
    pub fn new(id: impl Into<String>, secret: Vec<u8>) -> Self {
        Self {
            id: id.into(),
            secret,
            expiry: None,
            period: DEFAULT_PERIOD,
            digits: DEFAULT_DIGITS,
        }
    }

    /// Generate the current OTP code for this credential
    pub fn generate_otp(&self) -> crate::Result<String> {
        totp::generate_totp(&self.secret)
    }

    /// Generate OTP at a specific unix timestamp
    pub fn generate_otp_at(&self, unix_time: u64) -> crate::Result<String> {
        totp::generate_totp_at(&self.secret, unix_time, self.period, self.digits)
    }

    /// Get time remaining until current OTP expires
    pub fn time_remaining(&self) -> u64 {
        totp::time_remaining()
    }

    /// Get the secret as a base32 encoded string (for authenticator apps)
    pub fn secret_base32(&self) -> String {
        base32::encode(base32::Alphabet::Rfc4648 { padding: false }, &self.secret)
    }

    /// Convert to an otpauth:// URI for import into authenticator apps
    pub fn to_otpauth_uri(&self) -> String {
        let secret_b32 = self.secret_base32();
        format!(
            "otpauth://totp/VIP%20Access:{}?secret={}&issuer=Symantec&digits={}&period={}",
            self.id, secret_b32, self.digits, self.period
        )
    }

    /// Save credential to a JSON file
    pub fn save_to_file(&self, path: impl AsRef<std::path::Path>) -> crate::Result<()> {
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json)?;
        Ok(())
    }

    /// Load credential from a JSON file
    pub fn load_from_file(path: impl AsRef<std::path::Path>) -> crate::Result<Self> {
        let json = std::fs::read_to_string(path)?;
        let credential: Self = serde_json::from_str(&json)?;
        Ok(credential)
    }

    /// Create from base32-encoded secret (as used by authenticator apps)
    pub fn from_base32(id: impl Into<String>, secret_b32: &str) -> crate::Result<Self> {
        let secret = base32::decode(base32::Alphabet::Rfc4648 { padding: false }, secret_b32)
            .ok_or_else(|| crate::Error::Base32Decode("Invalid base32 input".into()))?;
        Ok(Self::new(id, secret))
    }

    /// Generate a QR code PNG image for import into authenticator apps
    /// Returns the PNG image bytes
    #[cfg(feature = "qrcode-gen")]
    pub fn to_qrcode_png(&self) -> crate::Result<Vec<u8>> {
        use image::Luma;
        use qrcode::QrCode;
        use std::io::Cursor;

        let uri = self.to_otpauth_uri();
        let code = QrCode::new(uri.as_bytes())
            .map_err(|e| crate::Error::crypto(format!("QR code generation failed: {}", e)))?;

        let image = code.render::<Luma<u8>>().build();

        let mut png_bytes = Vec::new();
        let mut cursor = Cursor::new(&mut png_bytes);
        image
            .write_to(&mut cursor, image::ImageFormat::Png)
            .map_err(|e| crate::Error::crypto(format!("PNG encoding failed: {}", e)))?;

        Ok(png_bytes)
    }

    /// Save QR code as a PNG file
    #[cfg(feature = "qrcode-gen")]
    pub fn save_qrcode(&self, path: impl AsRef<std::path::Path>) -> crate::Result<()> {
        let png_bytes = self.to_qrcode_png()?;
        std::fs::write(path, png_bytes)?;
        Ok(())
    }

    /// Print QR code to terminal using Unicode block characters
    pub fn print_qrcode_terminal(&self) -> crate::Result<()> {
        let uri = self.to_otpauth_uri();
        
        #[cfg(feature = "qrcode-gen")]
        {
            use qrcode::QrCode;
            let code = QrCode::new(uri.as_bytes())
                .map_err(|e| crate::Error::crypto(format!("QR code generation failed: {}", e)))?;
            
            let string = code.render()
                .light_color(' ')
                .dark_color('█')
                .quiet_zone(true)
                .build();
            
            println!("{}", string);
        }
        
        #[cfg(not(feature = "qrcode-gen"))]
        {
            println!("QR code generation requires 'qrcode-gen' feature.");
            println!("Scan this URI manually: {}", uri);
        }
        
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_credential_new() {
        let secret = vec![0x01, 0x02, 0x03, 0x04, 0x05];
        let cred = Credential::new("VSST12345678", secret.clone());

        assert_eq!(cred.id, "VSST12345678");
        assert_eq!(cred.secret, secret);
        assert_eq!(cred.period, 30);
        assert_eq!(cred.digits, 6);
    }

    #[test]
    fn test_secret_base32() {
        // Known test vector: "12345678901234567890" as bytes
        let secret = b"12345678901234567890".to_vec();
        let cred = Credential::new("TEST", secret);
        let b32 = cred.secret_base32();
        assert!(!b32.is_empty());
        assert!(b32.chars().all(|c| "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".contains(c)));
    }

    #[test]
    fn test_otpauth_uri() {
        let secret = b"12345678901234567890".to_vec();
        let cred = Credential::new("VSST00000001", secret);
        let uri = cred.to_otpauth_uri();

        assert!(uri.starts_with("otpauth://totp/"));
        assert!(uri.contains("VSST00000001"));
        assert!(uri.contains("secret="));
        assert!(uri.contains("issuer=Symantec"));
        assert!(uri.contains("digits=6"));
        assert!(uri.contains("period=30"));
    }

    #[test]
    fn test_serialization_roundtrip() {
        let secret = vec![0xDE, 0xAD, 0xBE, 0xEF];
        let cred = Credential::new("VSST12345678", secret);

        let json = serde_json::to_string(&cred).unwrap();
        let loaded: Credential = serde_json::from_str(&json).unwrap();

        assert_eq!(cred.id, loaded.id);
        assert_eq!(cred.secret, loaded.secret);
    }

    #[test]
    fn test_from_base32() {
        let b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // "12345678901234567890"
        let cred = Credential::from_base32("TEST", b32).unwrap();
        assert_eq!(cred.secret, b"12345678901234567890");
    }

    #[test]
    fn test_generate_otp() {
        let secret = b"12345678901234567890".to_vec();
        let cred = Credential::new("TEST", secret);
        let otp = cred.generate_otp().unwrap();

        assert_eq!(otp.len(), 6);
        assert!(otp.chars().all(|c| c.is_ascii_digit()));
    }
}
