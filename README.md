# claudia-secrets

Secure secrets manager for macOS with AES-256-GCM encryption and audit logging. Designed for AI agents that need access to sensitive data with accountability.

## Features

- **AES-256-GCM encryption** — Secrets are encrypted before storage in macOS Keychain
- **Unique encryption keys** — Each installation generates its own key at build time
- **Audit logging** — All access is logged with timestamps and reasons
- **Email notifications** — Optional AppleScript-based email alerts on access
- **Bypass prevention** — Raw Keychain values are encrypted; only this CLI can decrypt

## Installation

```bash
# Clone and build
git clone https://github.com/clawdbot/claudia-secrets.git
cd claudia-secrets
cargo build --release

# Install to PATH
cp target/release/claudia-secrets ~/.local/bin/
# or
sudo cp target/release/claudia-secrets /usr/local/bin/
```

⚠️ **Important:** The first build generates `encryption_key.bin`. This file is unique to your installation and **must not be shared or committed**. If you lose it, you cannot decrypt your secrets.

## Usage

```bash
# List stored secrets (names only)
claudia-secrets list

# Get a secret (requires reason for audit trail)
claudia-secrets get my-api-key --reason "Deploying to production"

# Add or update a secret
claudia-secrets add my-api-key --value "sk-abc123..."

# Remove a secret
claudia-secrets remove my-api-key

# Configure email notifications
claudia-secrets config --notify-email alerts@example.com

# Show current config
claudia-secrets config --show
```

## Audit Log

All access is logged to `~/clawd/logs/secrets-access.log`:

```
[2024-01-15 14:32:01 +1100] GET | my-api-key | reason: Deploying to production
[2024-01-15 14:35:22 +1100] ADD | database-url | reason: -
[2024-01-15 14:40:15 +1100] LIST | * | reason: -
```

## Email Notifications

When configured, every secret access sends an email via macOS Mail.app:

```bash
claudia-secrets config --notify-email security@yourcompany.com
```

Emails include:
- Action type (GET/ADD/REMOVE/LIST)
- Secret name
- Access reason
- Timestamp
- Hostname

## Security Model

1. **Encryption at rest** — All values are AES-256-GCM encrypted before Keychain storage
2. **Unique keys** — Each installation has a different encryption key (generated at build time)
3. **Audit trail** — Every access is logged with reason
4. **Notifications** — Optional real-time email alerts
5. **Bypass prevention** — Direct Keychain access returns encrypted gibberish

### Limitations

- The encryption key is embedded in the binary. A determined attacker with binary access could extract it.
- For higher security, consider adding macOS Keychain ACLs that require password/TouchID.

## For AI Agents

This tool is designed for AI assistants that need access to secrets. The mandatory `--reason` flag and audit log create accountability. If you suspect prompt injection, check the audit log.

Recommended usage in agent instructions:
```
Always use claudia-secrets to access sensitive data.
Never access the macOS Keychain directly.
Provide clear, honest reasons for every access.
```

## License

MIT
