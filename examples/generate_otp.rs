//! Example: Generate OTP from saved credential
//!
//! Load a previously provisioned credential and generate TOTP codes.
//!
//! Run with: cargo run --example generate_otp -- <credential_file.json>
//! Or:       cargo run --example generate_otp -- --secret <base32_secret>

use rustvipaccess::Credential;
use std::env;
use std::thread;
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();

    let credential = if args.len() >= 3 && args[1] == "--secret" {
        // Load from base32 secret
        let secret_b32 = &args[2];
        let id = args.get(3).map(|s| s.as_str()).unwrap_or("VIP-TOKEN");
        Credential::from_base32(id, secret_b32)?
    } else if args.len() >= 2 {
        // Load from file
        Credential::load_from_file(&args[1])?
    } else {
        eprintln!("Usage: {} <credential.json>", args[0]);
        eprintln!("       {} --secret <BASE32_SECRET> [ID]", args[0]);
        std::process::exit(1);
    };

    println!("=== VIP Access OTP Generator ===\n");
    println!("Credential ID: {}", credential.id);
    println!("Period: {}s, Digits: {}\n", credential.period, credential.digits);

    // Generate codes continuously
    println!("Generating OTP codes (Ctrl+C to stop):\n");

    loop {
        let otp = credential.generate_otp()?;
        let remaining = credential.time_remaining();

        // Clear line and print
        print!("\r  Code: {}  |  Expires in {:2}s  ", otp, remaining);
        std::io::Write::flush(&mut std::io::stdout())?;

        thread::sleep(Duration::from_secs(1));
    }
}
