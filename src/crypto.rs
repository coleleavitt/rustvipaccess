//! Cryptographic utilities for VIP Access provisioning
//!
//! VIP Access uses AES-128-CBC with hardcoded keys:
//! - Request signing: HMAC-SHA256 with static key
//! - Response decryption: AES-128-CBC with static key (IV from response)
//!
//! Note: Despite "PBE" naming in the protocol, no actual password-based
//! key derivation occurs - the keys are hardcoded constants.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::Error;

type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
type HmacSha256 = Hmac<Sha256>;

/// Hardcoded HMAC key for request signing (from python-vipaccess)
const REQUEST_HMAC_KEY: [u8; 32] = [
    0xdd, 0x0b, 0xa6, 0x92, 0xc3, 0x8a, 0xa3, 0xa9, 0x93, 0xa3, 0xaa, 0x26, 0x96, 0x8c, 0xd9, 0xc2,
    0xaa, 0x2a, 0xa2, 0xcb, 0x23, 0xb7, 0xc2, 0xd2, 0xaa, 0xaf, 0x8f, 0x8f, 0xc9, 0xa0, 0xa9, 0xa1,
];

/// Hardcoded AES key for token decryption (from python-vipaccess)
const TOKEN_ENCRYPTION_KEY: [u8; 16] = [
    0x01, 0xad, 0x9b, 0xc6, 0x82, 0xa3, 0xaa, 0x93, 0xa9, 0xa3, 0x23, 0x9a, 0x86, 0xd6, 0xcc, 0xd9,
];

/// Generate HMAC-SHA256 signature for provisioning request
///
/// The signature covers: timestamp + timestamp + client_id_type + client_id + dist_channel
pub fn sign_request(
    timestamp: i64,
    client_id_type: &str,
    client_id: &str,
    dist_channel: &str,
) -> String {
    let data_to_sign = format!(
        "{}{}{}{}{}",
        timestamp, timestamp, client_id_type, client_id, dist_channel
    );

    let mut mac = HmacSha256::new_from_slice(&REQUEST_HMAC_KEY)
        .expect("HMAC key length is valid");
    mac.update(data_to_sign.as_bytes());
    let signature = mac.finalize().into_bytes();

    base64::engine::general_purpose::STANDARD.encode(signature)
}

/// Decrypt the shared secret from VIP provisioning response
///
/// Uses AES-128-CBC with hardcoded key. IV comes from response.
/// The salt/iteration count in response are NOT used (misleading PBE naming).
pub fn decrypt_token_secret(iv_b64: &str, cipher_b64: &str) -> crate::Result<Vec<u8>> {
    let engine = base64::engine::general_purpose::STANDARD;

    let iv = engine.decode(iv_b64).map_err(Error::Base64Decode)?;
    let ciphertext = engine.decode(cipher_b64).map_err(Error::Base64Decode)?;

    if iv.len() != 16 {
        return Err(Error::InvalidKeyLength {
            expected: 16,
            got: iv.len(),
        });
    }

    let mut buffer = ciphertext.clone();
    let decrypted = Aes128CbcDec::new(TOKEN_ENCRYPTION_KEY.as_ref().into(), iv.as_slice().into())
        .decrypt_padded_mut::<Pkcs7>(&mut buffer)
        .map_err(|_| Error::InvalidPadding)?;

    Ok(decrypted.to_vec())
}

/// Generate request data for provisioning
pub fn generate_request_data() -> i64 {
    chrono::Utc::now().timestamp()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sign_request() {
        let signature = sign_request(1234567890, "BOARDID", "test-client", "Symantec");
        // Signature should be valid base64
        assert!(base64::engine::general_purpose::STANDARD
            .decode(&signature)
            .is_ok());
        // HMAC-SHA256 produces 32 bytes = 44 base64 chars (with padding)
        assert_eq!(signature.len(), 44);
    }

    #[test]
    fn test_decrypt_known_vector() {
        // Test vector from python-vipaccess tests
        // IV: Fsg1KafmAX80gUEDADijHw==
        // Cipher: ILBweOCEOoMBLJARzoeUIlu0+5m6b3khZljd5dozARk=
        // This should decrypt to a 20-byte HMAC-SHA1 secret

        let iv = "Fsg1KafmAX80gUEDADijHw==";
        let cipher = "ILBweOCEOoMBLJARzoeUIlu0+5m6b3khZljd5dozARk=";

        let result = decrypt_token_secret(iv, cipher);
        assert!(result.is_ok());
        let secret = result.unwrap();
        // HMAC-SHA1 secrets are typically 20 bytes
        assert_eq!(secret.len(), 20);
    }

    #[test]
    fn test_invalid_iv_length() {
        let short_iv = base64::engine::general_purpose::STANDARD.encode(&[0u8; 8]);
        let cipher = base64::engine::general_purpose::STANDARD.encode(&[0u8; 32]);
        let result = decrypt_token_secret(&short_iv, &cipher);
        assert!(result.is_err());
    }
}
