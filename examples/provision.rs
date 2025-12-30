//! Example: Provision a new VIP Access token
//!
//! This connects to Symantec's servers and obtains a new TOTP credential.
//!
//! Run with: cargo run --example provision

use rustvipaccess::{VipClient, TokenModel};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== VIP Access Token Provisioning ===\n");

    // Create client with SYMC model (works with PayPal and most services)
    let client = VipClient::new()
        .with_token_model(TokenModel::Symc);

    println!("Contacting Symantec provisioning server...");
    
    let credential = client.provision().await?;

    println!("\n=== Provisioning Successful! ===\n");
    println!("Credential ID: {}", credential.id);
    println!("Secret (hex):  {}", hex::encode(&credential.secret));
    println!("Secret (b32):  {}", credential.secret_base32());
    
    if let Some(ref expiry) = credential.expiry {
        println!("Expiry:        {}", expiry);
    }

    println!("\n=== Current OTP ===\n");
    let otp = credential.generate_otp()?;
    let remaining = credential.time_remaining();
    println!("Code: {} (expires in {}s)", otp, remaining);

    println!("\n=== OTPAuth URI (for authenticator apps) ===\n");
    println!("{}", credential.to_otpauth_uri());

    // Save to file
    let filename = format!("{}.json", credential.id);
    credential.save_to_file(&filename)?;
    println!("\n=== Credential saved to {} ===", filename);

    Ok(())
}
