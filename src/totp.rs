//! TOTP (Time-based One-Time Password) implementation per RFC 6238
//!
//! VIP Access uses standard TOTP with:
//! - HMAC-SHA1 algorithm
//! - 30-second time step
//! - 6-digit codes

use hmac::{Hmac, Mac};
use sha1::Sha1;

use crate::{DEFAULT_DIGITS, DEFAULT_PERIOD};

type HmacSha1 = Hmac<Sha1>;

/// Generate a TOTP code from a secret at the current time
pub fn generate_totp(secret: &[u8]) -> crate::Result<String> {
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| crate::Error::Time(e.to_string()))?
        .as_secs();

    generate_totp_at(secret, time, DEFAULT_PERIOD, DEFAULT_DIGITS)
}

/// Generate a TOTP code from a secret at a specific unix timestamp
pub fn generate_totp_at(
    secret: &[u8],
    unix_time: u64,
    period: u64,
    digits: u32,
) -> crate::Result<String> {
    let counter = unix_time / period;
    generate_hotp(secret, counter, digits)
}

/// Generate an HOTP code (RFC 4226) - the base algorithm for TOTP
fn generate_hotp(secret: &[u8], counter: u64, digits: u32) -> crate::Result<String> {
    let counter_bytes = counter.to_be_bytes();

    let mut mac =
        HmacSha1::new_from_slice(secret).map_err(|e| crate::Error::crypto(e.to_string()))?;
    mac.update(&counter_bytes);
    let result = mac.finalize().into_bytes();

    // Dynamic truncation per RFC 4226
    let offset = (result[19] & 0x0f) as usize;
    let binary = ((result[offset] & 0x7f) as u32) << 24
        | (result[offset + 1] as u32) << 16
        | (result[offset + 2] as u32) << 8
        | (result[offset + 3] as u32);

    // Modulo to get the desired number of digits
    let modulus = 10u32.pow(digits);
    let otp = binary % modulus;

    // Pad with leading zeros if necessary
    Ok(format!("{:0>width$}", otp, width = digits as usize))
}

/// Calculate the time remaining until the current TOTP code expires
pub fn time_remaining() -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    DEFAULT_PERIOD - (now % DEFAULT_PERIOD)
}

/// Get the current time step counter
pub fn current_counter() -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    now / DEFAULT_PERIOD
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hotp_rfc_vectors() {
        // RFC 4226 test vectors - secret "12345678901234567890"
        let secret = b"12345678901234567890";
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];

        for (counter, expected_otp) in expected.iter().enumerate() {
            let otp = generate_hotp(secret, counter as u64, 6).unwrap();
            assert_eq!(&otp, *expected_otp, "Counter {} failed", counter);
        }
    }

    #[test]
    fn test_totp_at_known_time() {
        // Test with a known secret and time
        let secret = b"12345678901234567890";
        // At time=59, counter=1 (with period=30)
        let otp = generate_totp_at(secret, 59, 30, 6).unwrap();
        assert_eq!(otp, "287082"); // Counter 1 from RFC vectors
    }

    #[test]
    fn test_otp_has_correct_length() {
        let secret = b"test_secret_key!";
        let otp = generate_totp(secret).unwrap();
        assert_eq!(otp.len(), 6);
        assert!(otp.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn test_time_remaining() {
        let remaining = time_remaining();
        assert!(remaining > 0);
        assert!(remaining <= 30);
    }

    #[test]
    fn test_leading_zeros_preserved() {
        // Find a secret/time combo that produces leading zeros
        let secret = b"12345678901234567890";
        // Counter 5 produces "254676" - no leading zeros
        // Counter 0 produces "755224" - no leading zeros
        // We verify the formatting works correctly
        for counter in 0..100 {
            let otp = generate_hotp(secret, counter, 6).unwrap();
            assert_eq!(otp.len(), 6, "OTP should always be 6 digits");
        }
    }
}
