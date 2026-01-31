use aes_gcm::{
    aead::{Aead, KeyInit, OsRng, rand_core::RngCore},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use chrono::Local;
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::process::Command;

// Encryption key generated at build time (unique per installation)
const ENCRYPTION_KEY: &[u8; 32] = include_bytes!(concat!(env!("OUT_DIR"), "/encryption_key.bin"));

const KEYCHAIN_SERVICE: &str = "claudia-secrets";

#[derive(Parser)]
#[command(name = "claudia-secrets")]
#[command(about = "Secure secrets manager with encryption and audit logging")]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// List all stored secrets
    List,
    /// Get a secret (requires reason for audit)
    Get {
        /// Name of the secret
        name: String,
        /// Reason for accessing this secret (required for audit)
        #[arg(short, long)]
        reason: String,
    },
    /// Add or update a secret
    Add {
        /// Name of the secret
        name: String,
        /// Value of the secret
        #[arg(short, long)]
        value: String,
    },
    /// Remove a secret
    Remove {
        /// Name of the secret
        name: String,
    },
    /// Configure settings (notification email, etc.)
    Config {
        /// Email address for access notifications
        #[arg(long)]
        notify_email: Option<String>,
        /// Show current configuration
        #[arg(long)]
        show: bool,
    },
}

#[derive(Serialize, Deserialize, Default)]
struct Config {
    notify_email: Option<String>,
}

fn get_config_path() -> std::path::PathBuf {
    let home = dirs::home_dir().expect("Could not find home directory");
    home.join(".config").join("claudia-secrets").join("config.toml")
}

fn get_log_path() -> std::path::PathBuf {
    let home = dirs::home_dir().expect("Could not find home directory");
    home.join("clawd").join("logs").join("secrets-access.log")
}

fn load_config() -> Config {
    let config_path = get_config_path();
    if config_path.exists() {
        let content = fs::read_to_string(&config_path).unwrap_or_default();
        toml::from_str(&content).unwrap_or_default()
    } else {
        Config::default()
    }
}

fn save_config(config: &Config) {
    let config_path = get_config_path();
    if let Some(parent) = config_path.parent() {
        fs::create_dir_all(parent).ok();
    }
    let content = toml::to_string_pretty(config).expect("Failed to serialize config");
    fs::write(&config_path, content).expect("Failed to write config");
}

fn send_notification(action: &str, name: &str, reason: Option<&str>) {
    let config = load_config();
    let Some(email) = config.notify_email else {
        return;
    };
    
    let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let hostname = Command::new("hostname")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    
    let reason_str = reason.unwrap_or("N/A");
    let subject = format!("[claudia-secrets] {} access: {}", action, name);
    let body = format!(
        "Secret Access Notification\\n\\n\
        Action: {}\\n\
        Secret: {}\\n\
        Reason: {}\\n\
        Time: {}\\n\
        Host: {}",
        action, name, reason_str, timestamp, hostname
    );
    
    let script = format!(
        r#"tell application "Mail"
            set newMessage to make new outgoing message with properties {{subject:"{}", content:"{}", visible:false}}
            tell newMessage
                make new to recipient at end of to recipients with properties {{address:"{}"}}
            end tell
            send newMessage
        end tell"#,
        subject, body, email
    );
    
    // Run AppleScript in background (don't block on email)
    Command::new("osascript")
        .args(["-e", &script])
        .spawn()
        .ok();
}

fn log_access(action: &str, name: &str, reason: Option<&str>) {
    let log_path = get_log_path();
    
    // Ensure log directory exists
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent).ok();
    }
    
    let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S %z");
    let reason_str = reason.unwrap_or("-");
    let log_entry = format!("[{}] {} | {} | reason: {}\n", timestamp, action, name, reason_str);
    
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .expect("Failed to open log file");
    
    file.write_all(log_entry.as_bytes())
        .expect("Failed to write to log file");
    
    // Send email notification
    send_notification(action, name, reason);
}

fn encrypt(plaintext: &str) -> String {
    let cipher = Aes256Gcm::new_from_slice(ENCRYPTION_KEY).unwrap();
    
    // Generate random 12-byte nonce
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .expect("Encryption failed");
    
    // Combine nonce + ciphertext and base64 encode
    let mut combined = nonce_bytes.to_vec();
    combined.extend(ciphertext);
    
    BASE64.encode(&combined)
}

fn decrypt(encrypted: &str) -> Result<String, String> {
    let combined = BASE64
        .decode(encrypted)
        .map_err(|_| "Invalid base64")?;
    
    if combined.len() < 12 {
        return Err("Invalid encrypted data".to_string());
    }
    
    let (nonce_bytes, ciphertext) = combined.split_at(12);
    let nonce = Nonce::from_slice(nonce_bytes);
    
    let cipher = Aes256Gcm::new_from_slice(ENCRYPTION_KEY).unwrap();
    
    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| "Decryption failed")?;
    
    String::from_utf8(plaintext).map_err(|_| "Invalid UTF-8".to_string())
}

fn keychain_add(name: &str, value: &str) -> Result<(), String> {
    // Delete existing if present (ignore errors)
    Command::new("security")
        .args(["delete-generic-password", "-s", KEYCHAIN_SERVICE, "-a", name])
        .output()
        .ok();
    
    let output = Command::new("security")
        .args([
            "add-generic-password",
            "-s", KEYCHAIN_SERVICE,
            "-a", name,
            "-w", value,
            "-U",
        ])
        .output()
        .map_err(|e| format!("Failed to run security command: {}", e))?;
    
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).to_string())
    }
}

fn keychain_get(name: &str) -> Result<String, String> {
    let output = Command::new("security")
        .args([
            "find-generic-password",
            "-s", KEYCHAIN_SERVICE,
            "-a", name,
            "-w",
        ])
        .output()
        .map_err(|e| format!("Failed to run security command: {}", e))?;
    
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err("Secret not found".to_string())
    }
}

fn keychain_delete(name: &str) -> Result<(), String> {
    let output = Command::new("security")
        .args([
            "delete-generic-password",
            "-s", KEYCHAIN_SERVICE,
            "-a", name,
        ])
        .output()
        .map_err(|e| format!("Failed to run security command: {}", e))?;
    
    if output.status.success() {
        Ok(())
    } else {
        Err("Secret not found".to_string())
    }
}

fn keychain_list() -> Vec<String> {
    let output = Command::new("security")
        .args(["dump-keychain"])
        .output()
        .expect("Failed to run security command");
    
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut secrets = Vec::new();
    let mut current_acct: Option<String> = None;
    
    for line in stdout.lines() {
        // Look for account name
        if line.contains("\"acct\"") {
            if let Some(start) = line.find("<blob>=\"") {
                let rest = &line[start + 8..];
                if let Some(end) = rest.find('"') {
                    current_acct = Some(rest[..end].to_string());
                }
            }
        }
        // Check if this entry belongs to our service
        if line.contains("\"svce\"") && line.contains(&format!("\"{}\"", KEYCHAIN_SERVICE)) {
            if let Some(acct) = current_acct.take() {
                secrets.push(acct);
            }
        }
        // Reset on new keychain entry
        if line.starts_with("keychain:") {
            current_acct = None;
        }
    }
    
    secrets
}

fn main() {
    let cli = Cli::parse();
    
    match cli.command {
        Commands::List => {
            log_access("LIST", "*", None);
            let secrets = keychain_list();
            if secrets.is_empty() {
                println!("No secrets stored.");
            } else {
                println!("Available secrets:");
                for name in secrets {
                    println!("  - {}", name);
                }
            }
        }
        Commands::Get { name, reason } => {
            log_access("GET", &name, Some(&reason));
            match keychain_get(&name) {
                Ok(encrypted) => match decrypt(&encrypted) {
                    Ok(plaintext) => println!("{}", plaintext),
                    Err(e) => {
                        eprintln!("Error decrypting: {}", e);
                        std::process::exit(1);
                    }
                },
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            }
        }
        Commands::Add { name, value } => {
            let encrypted = encrypt(&value);
            match keychain_add(&name, &encrypted) {
                Ok(()) => {
                    log_access("ADD", &name, None);
                    println!("Secret '{}' stored successfully.", name);
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            }
        }
        Commands::Remove { name } => {
            match keychain_delete(&name) {
                Ok(()) => {
                    log_access("REMOVE", &name, None);
                    println!("Secret '{}' removed.", name);
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            }
        }
        Commands::Config { notify_email, show } => {
            let mut config = load_config();
            let should_show = show || notify_email.is_none();
            
            if let Some(email) = notify_email {
                config.notify_email = Some(email.clone());
                save_config(&config);
                println!("Notification email set to: {}", email);
            }
            
            if should_show {
                println!("Current configuration:");
                println!("  notify_email: {}", config.notify_email.as_deref().unwrap_or("(not set)"));
                println!("\nConfig file: {}", get_config_path().display());
            }
        }
    }
}
