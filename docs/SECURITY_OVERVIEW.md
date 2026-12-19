# Security Overview: Satset Sync for Obsidian

This document describes the security model of the Satset Sync plugin from version 2.0.0 (port in progress, not released yet). Version 1.3.0 and older no longer work.

## Encryption Model

```text
Satset Web App (your browser)
  Notes encrypted with AES-GCM 256-bit under a random data key (DEK).
  The DEK is wrapped by a key derived from your encryption passphrase
  (PBKDF2-SHA256, 600,000 iterations).
        |  HTTPS
        v
Satset server
  Stores ciphertext and the wrapped DEK only. Never sees the passphrase.
        |  HTTPS, read key
        v
Obsidian Plugin (your device)
  Unwraps the DEK with your passphrase, decrypts notes,
  writes plaintext .md files to the vault.
```

## What the Encryption Covers

| Segment | Encrypted? | Details |
| :--- | :--- | :--- |
| Web app to Satset server | Yes | AES-GCM 256-bit ciphertext over HTTPS |
| Stored on the Satset server | Yes | Ciphertext and the passphrase-wrapped DEK; the server cannot unwrap it |
| Satset server to plugin | Yes | Ciphertext over HTTPS |
| **Inside the Obsidian vault** | **No** | **The plugin writes plaintext Markdown** |

## Local Storage

The plugin creates and manages:

- **Synced notes** (`<vault>/Satset/*.md`): plaintext Markdown with YAML frontmatter
- **Plugin settings** (`<vault>/.obsidian/plugins/satset-sync/data.json`): the server URL, your read key, and **your encryption passphrase in plaintext**

Anyone who can read `data.json` can download and decrypt every note in your account with the read key and passphrase it holds. Treat the vault folder like a password store:

1. **Enable full-disk encryption** (BitLocker, FileVault, LUKS) on every device with this vault
2. **Exclude `.obsidian/plugins/satset-sync/data.json` from cloud sync and backups** you do not control
3. **Lock your device** when unattended
4. **Revoke the read key** in Satset (Integrations, API Keys) if a device or backup is lost; revocation stops access at once

## Authentication

- The read key is an API key with the `notes:read` scope. It can only read your notes and the wrapped DEK; it cannot write, and agent keys (scope `inbox`) cannot read
- The key travels in the `Authorization: Bearer` header over HTTPS, never in a URL
- The server stores only a SHA-256 hash of the key
- The server returns the DEK wrapped by your passphrase only; the recovery-key wrapping never leaves the server

## Network Security

- All requests go to the Satset server URL in the settings (default `https://satset.belajarcarabelajar.com`); the plugin refuses plain http
- No analytics, telemetry, or tracking

## Threat Model

| Threat | Mitigated? | How |
| :--- | :--- | :--- |
| Satset server breach | Yes, with a strong passphrase | Attacker gets ciphertext and a passphrase-wrapped DEK; guessing the passphrase costs 600,000 PBKDF2 rounds per try |
| Satset server operator reading notes | Yes | The passphrase never leaves your devices |
| Network interception | Yes | HTTPS |
| Read key leak alone | Partial | Attacker can download ciphertext and try passphrases offline; revoke the key |
| Copy of your vault folder (backup, cloud sync, stolen unlocked device) | No | `data.json` holds the read key and passphrase; synced notes are plaintext |
| Local device theft (powered off) | Partial | Only with full-disk encryption |

## Responsible Disclosure

Report a vulnerability privately through [GitHub private vulnerability reporting](https://github.com/belajarcarabelajar/satset-obsidian-sync/security/advisories/new) or by email to the maintainer listed in the Satset `SECURITY.md`.

## Related Documentation

- [README: Encryption & Privacy](../README.md#-encryption--privacy)
- [README: Troubleshooting](../README.md#-troubleshooting)
