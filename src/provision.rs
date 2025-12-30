//! VIP Access provisioning client
//!
//! Implements the Symantec VIP Access provisioning protocol to obtain
//! new TOTP credentials from Symantec's servers.

use quick_xml::de::from_str as xml_from_str;
use serde::Deserialize;

use crate::{crypto, Credential, Error, PROVISIONING_URL, VIP_NAMESPACE};

const VALIDATION_URL: &str = "https://vip.symantec.com/otpCheck";

/// Token model types supported by VIP Access
#[derive(Debug, Clone, Copy, Default)]
pub enum TokenModel {
    /// Mobile token (SYMC) - works with most services including PayPal
    #[default]
    Symc,
    /// Desktop token (VSST)
    Vsst,
    /// Mobile token alternate (VSMT)
    Vsmt,
    /// Desktop token alternate (SYDC)
    Sydc,
}

impl TokenModel {
    fn as_str(&self) -> &'static str {
        match self {
            TokenModel::Symc => "SYMC",
            TokenModel::Vsst => "VSST",
            TokenModel::Vsmt => "VSMT",
            TokenModel::Sydc => "SYDC",
        }
    }
}

/// VIP Access provisioning client
#[derive(Debug, Clone)]
pub struct VipClient {
    client: reqwest::Client,
    token_model: TokenModel,
    client_id: String,
}

impl Default for VipClient {
    fn default() -> Self {
        Self::new()
    }
}

impl VipClient {
    /// Create a new VIP client with default settings
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::new(),
            token_model: TokenModel::default(),
            client_id: format!("rustvipaccess-{}", env!("CARGO_PKG_VERSION")),
        }
    }

    /// Set the token model type
    pub fn with_token_model(mut self, model: TokenModel) -> Self {
        self.token_model = model;
        self
    }

    /// Set a custom client ID
    pub fn with_client_id(mut self, id: impl Into<String>) -> Self {
        self.client_id = id.into();
        self
    }

    /// Provision a new VIP Access credential
    pub async fn provision(&self) -> crate::Result<Credential> {
        let timestamp = crypto::generate_request_data();
        let request_xml = self.build_request_xml(timestamp);

        let response = self
            .client
            .post(PROVISIONING_URL)
            .header("Content-Type", "application/xml")
            .body(request_xml)
            .send()
            .await?;

        let response_text = response.text().await?;
        self.parse_response(&response_text)
    }

    /// Validate a credential against Symantec's OTP check service
    /// Returns Ok(true) if valid, Ok(false) if invalid, Err on network/parse error
    pub async fn validate_credential(&self, credential: &Credential) -> crate::Result<bool> {
        let otp = credential.generate_otp()?;
        self.validate_otp(&credential.id, &otp).await
    }

    /// Validate an OTP code for a given credential ID
    pub async fn validate_otp(&self, credential_id: &str, otp: &str) -> crate::Result<bool> {
        if otp.len() != 6 {
            return Err(Error::InvalidCredential("OTP must be 6 digits".into()));
        }

        let otp_chars: Vec<char> = otp.chars().collect();
        let form_data = [
            ("cr1", otp_chars[0].to_string()),
            ("cr2", otp_chars[1].to_string()),
            ("cr3", otp_chars[2].to_string()),
            ("cr4", otp_chars[3].to_string()),
            ("cr5", otp_chars[4].to_string()),
            ("cr6", otp_chars[5].to_string()),
            ("cred", credential_id.to_string()),
            ("continue", "otp_check".to_string()),
        ];

        let response = self
            .client
            .post(VALIDATION_URL)
            .form(&form_data)
            .send()
            .await?;

        let body = response.text().await?;
        Ok(body.contains("Your VIP Credential is working correctly"))
    }

    fn build_request_xml(&self, timestamp: i64) -> String {
        let client_id_type = "BOARDID";
        let dist_channel = "Symantec";
        let app_handle = "iMac010200";

        let data_signature =
            crypto::sign_request(timestamp, client_id_type, &self.client_id, dist_channel);

        format!(
            r#"<?xml version="1.0" encoding="UTF-8" ?>
<GetSharedSecret Id="{timestamp}" Version="2.0"
    xmlns="{namespace}"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
    <TokenModel>{token_model}</TokenModel>
    <ActivationCode></ActivationCode>
    <OtpAlgorithm type="HMAC-SHA1-TRUNC-6DIGITS"/>
    <SharedSecretDeliveryMethod>HTTPS</SharedSecretDeliveryMethod>
    <Extension extVersion="auth" xsi:type="vip:ProvisionInfoType"
        xmlns:vip="{namespace}">
        <AppHandle>{app_handle}</AppHandle>
        <ClientIDType>{client_id_type}</ClientIDType>
        <ClientID>{client_id}</ClientID>
        <DistChannel>{dist_channel}</DistChannel>
        <ClientTimestamp>{timestamp}</ClientTimestamp>
        <Data>{data}</Data>
    </Extension>
</GetSharedSecret>"#,
            timestamp = timestamp,
            namespace = VIP_NAMESPACE,
            token_model = self.token_model.as_str(),
            app_handle = app_handle,
            client_id_type = client_id_type,
            client_id = self.client_id,
            dist_channel = dist_channel,
            data = data_signature,
        )
    }

    fn parse_response(&self, xml: &str) -> crate::Result<Credential> {
        // Parse the XML response
        let response: GetSharedSecretResponse =
            xml_from_str(xml).map_err(|e| Error::XmlParse(e))?;

        // Check status
        if response.status.reason_code != "0000" {
            return Err(Error::provisioning_failed(
                &response.status.reason_code,
                &response.status.status_message,
            ));
        }

        // Extract secret container
        let container = response
            .secret_container
            .ok_or_else(|| Error::invalid_response("Missing SecretContainer"))?;

        let device = container.device;
        let secret = device.secret;
        let encryption = container.encryption_method;

        // Decrypt the shared secret
        let decrypted_secret = crypto::decrypt_token_secret(&encryption.iv, &secret.data.cipher)?;

        // Build credential
        let mut credential = Credential::new(&secret.id, decrypted_secret);
        credential.expiry = Some(secret.expiry);

        // Parse period from Usage if available
        if let Some(time_step) = secret.usage.time_step {
            credential.period = time_step;
        }

        Ok(credential)
    }
}

// XML response structures for deserialization

#[derive(Debug, Deserialize)]
#[serde(rename = "GetSharedSecretResponse")]
struct GetSharedSecretResponse {
    #[serde(rename = "Status")]
    status: Status,
    #[serde(rename = "SecretContainer")]
    secret_container: Option<SecretContainer>,
    #[serde(rename = "UTCTimestamp")]
    utc_timestamp: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct Status {
    #[serde(rename = "ReasonCode")]
    reason_code: String,
    #[serde(rename = "StatusMessage")]
    status_message: String,
}

#[derive(Debug, Deserialize)]
struct SecretContainer {
    #[serde(rename = "EncryptionMethod")]
    encryption_method: EncryptionMethod,
    #[serde(rename = "Device")]
    device: Device,
}

#[derive(Debug, Deserialize)]
struct EncryptionMethod {
    #[serde(rename = "PBESalt")]
    pbe_salt: String,
    #[serde(rename = "PBEIterationCount")]
    pbe_iteration_count: u32,
    #[serde(rename = "IV")]
    iv: String,
}

#[derive(Debug, Deserialize)]
struct Device {
    #[serde(rename = "Secret")]
    secret: Secret,
}

#[derive(Debug, Deserialize)]
struct Secret {
    #[serde(rename = "@Id")]
    id: String,
    #[serde(rename = "@type")]
    secret_type: Option<String>,
    #[serde(rename = "Issuer")]
    issuer: Option<String>,
    #[serde(rename = "Usage")]
    usage: Usage,
    #[serde(rename = "FriendlyName")]
    friendly_name: Option<String>,
    #[serde(rename = "Data")]
    data: SecretData,
    #[serde(rename = "Expiry")]
    expiry: String,
}

#[derive(Debug, Deserialize)]
struct Usage {
    #[serde(rename = "AI")]
    ai: Option<AlgorithmInfo>,
    #[serde(rename = "TimeStep")]
    time_step: Option<u64>,
    #[serde(rename = "Time")]
    time: Option<i64>,
    #[serde(rename = "ClockDrift")]
    clock_drift: Option<i32>,
    #[serde(rename = "Counter")]
    counter: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct AlgorithmInfo {
    #[serde(rename = "@type")]
    algorithm_type: String,
}

#[derive(Debug, Deserialize)]
struct SecretData {
    #[serde(rename = "Cipher")]
    cipher: String,
    #[serde(rename = "Digest")]
    digest: Option<DigestInfo>,
}

#[derive(Debug, Deserialize)]
struct DigestInfo {
    #[serde(rename = "@algorithm")]
    algorithm: Option<String>,
    #[serde(rename = "$text")]
    value: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_RESPONSE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<GetSharedSecretResponse RequestId="1412030064" Version="2.0" 
    xmlns="http://www.verisign.com/2006/08/vipservice">
  <Status>
    <ReasonCode>0000</ReasonCode>
    <StatusMessage>Success</StatusMessage>
  </Status>
  <SharedSecretDeliveryMethod>HTTPS</SharedSecretDeliveryMethod>
  <SecretContainer Version="1.0">
    <EncryptionMethod>
      <PBESalt>u5lgf1Ek8WA0iiIwVkjy26j6pfk=</PBESalt>
      <PBEIterationCount>50</PBEIterationCount>
      <IV>Fsg1KafmAX80gUEDADijHw==</IV>
    </EncryptionMethod>
    <Device>
      <Secret type="HOTP" Id="SYMC26070843">
        <Issuer>OU = ID Protection Center, O = VeriSign, Inc.</Issuer>
        <Usage otp="true">
          <AI type="HMAC-SHA1-TRUNC-6DIGITS"/>
          <TimeStep>30</TimeStep>
          <Time>0</Time>
          <ClockDrift>4</ClockDrift>
        </Usage>
        <FriendlyName>OU = ID Protection Center, O = VeriSign, Inc.</FriendlyName>
        <Data>
          <Cipher>ILBweOCEOoMBLJARzoeUIlu0+5m6b3khZljd5dozARk=</Cipher>
          <Digest algorithm="HMAC-SHA1">MoaidW7XDzeTZJqhfRQCZEieARM=</Digest>
        </Data>
        <Expiry>2017-09-25T23:36:22.056Z</Expiry>
      </Secret>
    </Device>
  </SecretContainer>
  <UTCTimestamp>1412030065</UTCTimestamp>
</GetSharedSecretResponse>"#;

    #[test]
    fn test_parse_response() {
        let client = VipClient::new();
        let credential = client.parse_response(TEST_RESPONSE).unwrap();

        assert_eq!(credential.id, "SYMC26070843");
        assert_eq!(credential.period, 30);
        assert_eq!(credential.secret.len(), 20); // HMAC-SHA1 key length
        assert!(credential.expiry.is_some());
    }

    #[test]
    fn test_build_request_xml() {
        let client = VipClient::new();
        let xml = client.build_request_xml(1234567890);

        assert!(xml.contains("GetSharedSecret"));
        assert!(xml.contains("Id=\"1234567890\""));
        assert!(xml.contains("<TokenModel>SYMC</TokenModel>"));
        assert!(xml.contains("<Data>"));
        assert!(xml.contains(VIP_NAMESPACE));
    }

    #[test]
    fn test_token_model() {
        let client = VipClient::new().with_token_model(TokenModel::Vsst);
        let xml = client.build_request_xml(1234567890);
        assert!(xml.contains("<TokenModel>VSST</TokenModel>"));
    }

    #[test]
    fn test_error_response() {
        let error_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<GetSharedSecretResponse xmlns="http://www.verisign.com/2006/08/vipservice">
  <Status>
    <ReasonCode>4E0D</ReasonCode>
    <StatusMessage>Unsupported token model</StatusMessage>
  </Status>
</GetSharedSecretResponse>"#;

        let client = VipClient::new();
        let result = client.parse_response(error_xml);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("4E0D"));
    }
}
