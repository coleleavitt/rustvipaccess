use rustvipaccess::{Credential, TokenModel, VipClient};
use std::env;
use std::io::{self, Write};
use std::thread;
use std::time::Duration;

fn print_usage(program: &str) {
    eprintln!("VIP Access - Symantec TOTP Token Manager\n");
    eprintln!("Usage: {} <command> [options]\n", program);
    eprintln!("Commands:");
    eprintln!("  provision [--model <SYMC|VSST|VSMT|SYDC>]  Provision a new token");
    eprintln!("  generate <credential.json>                 Generate OTP codes");
    eprintln!("  validate <credential.json>                 Validate token with Symantec");
    eprintln!("  show <credential.json>                     Show credential details");
    eprintln!("  qrcode <credential.json> [output.png]      Generate QR code");
    eprintln!("\nExamples:");
    eprintln!("  {} provision", program);
    eprintln!("  {} provision --model VSST", program);
    eprintln!("  {} generate SYMC12345678.json", program);
    eprintln!("  {} validate SYMC12345678.json", program);
}

fn parse_token_model(s: &str) -> Option<TokenModel> {
    match s.to_uppercase().as_str() {
        "SYMC" => Some(TokenModel::Symc),
        "VSST" => Some(TokenModel::Vsst),
        "VSMT" => Some(TokenModel::Vsmt),
        "SYDC" => Some(TokenModel::Sydc),
        _ => None,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    let program = &args[0];

    if args.len() < 2 {
        print_usage(program);
        std::process::exit(1);
    }

    match args[1].as_str() {
        "provision" => cmd_provision(&args[2..]).await?,
        "generate" => cmd_generate(&args[2..])?,
        "validate" => cmd_validate(&args[2..]).await?,
        "show" => cmd_show(&args[2..])?,
        "qrcode" => cmd_qrcode(&args[2..])?,
        "help" | "--help" | "-h" => print_usage(program),
        _ => {
            eprintln!("Unknown command: {}", args[1]);
            print_usage(program);
            std::process::exit(1);
        }
    }

    Ok(())
}

async fn cmd_provision(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut model = TokenModel::Symc;

    let mut i = 0;
    while i < args.len() {
        if args[i] == "--model" && i + 1 < args.len() {
            model = parse_token_model(&args[i + 1])
                .ok_or_else(|| format!("Invalid token model: {}", args[i + 1]))?;
            i += 2;
        } else {
            i += 1;
        }
    }

    println!("=== VIP Access Token Provisioning ===\n");
    println!("Token model: {:?}", model);
    println!("Contacting Symantec provisioning server...\n");

    let client = VipClient::new().with_token_model(model);
    let credential = client.provision().await?;

    println!("Provisioning successful!\n");
    println!("Credential ID: {}", credential.id);
    println!("Secret (b32):  {}", credential.secret_base32());

    if let Some(ref expiry) = credential.expiry {
        println!("Expiry:        {}", expiry);
    }

    let otp = credential.generate_otp()?;
    let remaining = credential.time_remaining();
    println!("\nCurrent OTP:   {} (expires in {}s)", otp, remaining);

    println!("\nOTPAuth URI (for authenticator apps):");
    println!("{}", credential.to_otpauth_uri());

    let filename = format!("{}.json", credential.id);
    credential.save_to_file(&filename)?;
    println!("\nCredential saved to: {}", filename);

    println!("\nValidating token with Symantec...");
    match client.validate_credential(&credential).await {
        Ok(true) => println!("Token validated successfully!"),
        Ok(false) => println!("Warning: Token validation failed. OTP may be out of sync."),
        Err(e) => println!("Warning: Could not validate token: {}", e),
    }

    Ok(())
}

fn cmd_generate(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.is_empty() {
        return Err("Usage: generate <credential.json>".into());
    }

    let credential = Credential::load_from_file(&args[0])?;

    println!("=== VIP Access OTP Generator ===\n");
    println!("Credential ID: {}", credential.id);
    println!("Period: {}s\n", credential.period);
    println!("Generating OTP codes (Ctrl+C to stop):\n");

    loop {
        let otp = credential.generate_otp()?;
        let remaining = credential.time_remaining();

        print!("\r  Code: {}  |  Expires in {:2}s  ", otp, remaining);
        io::stdout().flush()?;

        thread::sleep(Duration::from_secs(1));
    }
}

async fn cmd_validate(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.is_empty() {
        return Err("Usage: validate <credential.json>".into());
    }

    let credential = Credential::load_from_file(&args[0])?;
    let client = VipClient::new();

    println!("Validating {} with Symantec...", credential.id);

    let otp = credential.generate_otp()?;
    println!("Using OTP: {}", otp);

    match client.validate_credential(&credential).await {
        Ok(true) => {
            println!("\nToken is VALID - working correctly!");
            Ok(())
        }
        Ok(false) => {
            println!("\nToken validation FAILED.");
            println!("The OTP may be out of sync with server time.");
            std::process::exit(1);
        }
        Err(e) => Err(e.into()),
    }
}

fn cmd_show(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.is_empty() {
        return Err("Usage: show <credential.json>".into());
    }

    let credential = Credential::load_from_file(&args[0])?;

    println!("=== VIP Access Credential ===\n");
    println!("Credential ID: {}", credential.id);
    println!("Secret (hex):  {}", hex::encode(&credential.secret));
    println!("Secret (b32):  {}", credential.secret_base32());
    println!("Period:        {}s", credential.period);
    println!("Digits:        {}", credential.digits);

    if let Some(ref expiry) = credential.expiry {
        println!("Expiry:        {}", expiry);
    }

    println!("\nOTPAuth URI:");
    println!("{}", credential.to_otpauth_uri());

    println!("\nCurrent OTP:   {}", credential.generate_otp()?);
    println!("Time remaining: {}s", credential.time_remaining());

    credential.print_qrcode_terminal()?;

    Ok(())
}

fn cmd_qrcode(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    if args.is_empty() {
        return Err("Usage: qrcode <credential.json> [output.png]".into());
    }

    let credential = Credential::load_from_file(&args[0])?;

    #[cfg(feature = "qrcode-gen")]
    {
        let output = if args.len() > 1 {
            args[1].clone()
        } else {
            format!("{}_qrcode.png", credential.id)
        };

        credential.save_qrcode(&output)?;
        println!("QR code saved to: {}", output);
    }

    #[cfg(not(feature = "qrcode-gen"))]
    {
        println!("QR code PNG generation requires the 'qrcode-gen' feature.");
        println!("Recompile with: cargo build --features qrcode-gen\n");
    }

    println!("Terminal QR code:\n");
    credential.print_qrcode_terminal()?;

    println!("\nOTPAuth URI: {}", credential.to_otpauth_uri());

    Ok(())
}
