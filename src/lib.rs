//! # rustvipaccess
//!
//! A Rust implementation of Symantec VIP Access TOTP provisioning and generation.
//!
//! This crate provides functionality to:
//! - Provision new VIP Access tokens from Symantec's servers
//! - Generate TOTP codes compatible with VIP Access
//! - Export credentials to standard `otpauth://` URIs for use with other authenticator apps
//!
//! ## Example
//!
//! ```rust,no_run
//! use rustvipaccess::{VipClient, Credential};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // Provision a new token
//!     let client = VipClient::new();
//!     let credential = client.provision().await?;
//!     
//!     println!("Credential ID: {}", credential.id);
//!     println!("Current OTP: {}", credential.generate_otp()?);
//!     println!("OTPAuth URI: {}", credential.to_otpauth_uri());
//!     
//!     Ok(())
//! }
//! ```
//!
//! ## Protocol Details
//!
//! VIP Access uses a proprietary XML-based provisioning protocol over HTTPS:
//! - Provisioning endpoint: `https://services.vip.symantec.com/prov`
//! - XML namespace: `http://www.verisign.com/2006/08/vipservice`
//! - Encryption: PBE-AES128-CBC for shared secret delivery
//! - OTP Algorithm: Standard TOTP (RFC 6238) with HMAC-SHA1, 30-second period, 6 digits

pub mod credential;
pub mod crypto;
pub mod error;
pub mod provision;
pub mod totp;

pub use credential::Credential;
pub use error::{Error, Result};
pub use provision::{TokenModel, VipClient};
pub use totp::generate_totp;

/// VIP Access provisioning service URL
pub const PROVISIONING_URL: &str = "https://services.vip.symantec.com/prov";

/// VIP Access service XML namespace
pub const VIP_NAMESPACE: &str = "http://www.verisign.com/2006/08/vipservice";

/// Default TOTP period in seconds
pub const DEFAULT_PERIOD: u64 = 30;

/// Default TOTP digits
pub const DEFAULT_DIGITS: u32 = 6;

/// VIP Access token ID prefix
pub const TOKEN_PREFIX: &str = "VSST";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_constants() {
        assert!(PROVISIONING_URL.starts_with("https://"));
        assert_eq!(DEFAULT_PERIOD, 30);
        assert_eq!(DEFAULT_DIGITS, 6);
    }
}
