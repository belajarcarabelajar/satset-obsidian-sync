> **Version 2.0.0 (December 2026, not released yet).** This branch is version 2.0.0, which syncs from the current Satset API with a **read key** and your **encryption passphrase**. Version 1.3.0 and older no longer work: they call a sync server that was shut down when Satset moved to Cloudflare. Once a 2.0.0 release is listed under [Releases](https://github.com/belajarcarabelajar/satset-obsidian-sync/releases), update, create a read key and connect again (see [Getting Started](#-getting-started)); your sync folder and interval are kept.
>
> Obsidian sync needs a Satset **Pro** or **Team** plan.

# Satset Sync for Obsidian

Synchronize your [Satset Note-taking](https://satset-notetaking.pages.dev) notes directly into your Obsidian vault — including **encrypted notes** with automatic decryption.

## ✨ Features

- **One-way sync** (Satset → Obsidian) — your notes in Obsidian are read-only copies
- **Encrypted notes support**: notes stored encrypted on the Satset server (AES-GCM 256) are decrypted locally by the plugin
- **Automatic sync** — configurable interval (default: every 5 minutes)
- **Manual sync** — via ribbon icon or command palette
- **Frontmatter metadata** — each note includes `satset_id`, `created_at`, `updated_at`, tags, pinned/archived status
- **Force resync** — button to re-download all notes from scratch
- **Deduplication** — existing notes are updated in-place, never duplicated

## 📦 Installation

### Manual Installation from GitHub Releases (Recommended)

1. Open [Releases](https://github.com/belajarcarabelajar/satset-obsidian-sync/releases), pick release 2.0.0 or later (older releases cannot connect to the current Satset), and download these three files:
   - `main.js`
   - `manifest.json`
   - `styles.css`
2. Create the plugin folder (if it doesn't exist). Its name is the plugin `id` from `manifest.json`, which is `satset-sync`:  
   `<your-vault>/.obsidian/plugins/satset-sync/`
3. Copy the three files into that folder
4. Restart Obsidian
5. Open **Settings** → **Community plugins**, turn on community plugins if asked, and enable **Satset Sync** under **Installed plugins**
6. Go to **Settings** → **Satset Sync** and enter your **read key** and **encryption passphrase** (see [Getting Started](#-getting-started))
7. Click **Connect** and verify the status shows "Connected"

> [!NOTE]
> The plugin stores its configuration in `data.json` inside the plugin folder.  
> If you update the plugin files manually, the old `data.json` is preserved, so your saved settings persist.  
> Updating from 1.3.0 or older clears the old key and sync history from `data.json` on first load, because that key cannot read the current API. Your sync folder and interval are kept.

### From Community Plugins (Pending Review)

Satset Sync is pending review for the Obsidian Community Plugins directory, so it cannot be installed from **Browse** yet. Use the manual installation above until it is listed.

## 🚀 Getting Started

### 1. Create a Satset Account

If you don't have one, sign up at [satset-notetaking.pages.dev](https://satset-notetaking.pages.dev).

### 2. Set an Encryption Passphrase

If you have not done so yet, set an encryption passphrase in the Satset web app. The plugin needs it to decrypt your notes.

### 3. Create a Read Key

1. Log in to [Satset Note-taking](https://satset-notetaking.pages.dev)
2. Open the **Integrations** page
3. Click **Buat Key Baca** to create a read key, and copy it. It is shown only once

> **Important**: A read key can read every note in your account. Keep it secret, and revoke it on the Integrations page if a device or backup is lost.

### 4. Connect in Obsidian

1. Open **Settings** → **Satset Sync**
2. Paste your **read key** into the Read key field
3. Enter your **encryption passphrase**
4. Click **Connect**. The plugin checks the key and unlocks your data key with the passphrase
5. You should see **✅ Connected as <your-email@example.com>**

> **Note**: The read key and the passphrase are stored in plaintext in the plugin's `data.json` file. Only the read key is sent, and only to your Satset server; the passphrase never leaves your device. See [Security Overview](docs/SECURITY_OVERVIEW.md).

### 5. Sync Your Notes

- Click the 🔄 icon in the left ribbon, or
- Use the command palette: `Satset Sync: Sync notes from Satset`

Your notes will appear in the `Satset/` folder (configurable in settings).

## ⚙️ Settings

| Setting | Description | Default |
| :--- | :--- | :--- |
| **Server URL** | The Satset server to sync from; change it only if you host Satset yourself | `https://satset.belajarcarabelajar.com` |
| **Read Key** | A Satset read key from the Integrations page | none |
| **Encryption Passphrase** | The passphrase you set in the Satset web app; stored in plaintext in `data.json` | none |
| **Sync Folder** | Vault folder for synced notes | `Satset` |
| **Auto-sync Interval** | Minutes between auto-syncs (0 = manual only) | `5` |
| **Force Full Resync** | Clear sync history and re-download everything | — |

## 🔐 Encryption & Privacy

> [!WARNING]
> **Important Security Note:**  
> When you sync notes to Obsidian using this plugin, they are **decrypted** and stored as standard Markdown (`.md`) files in your vault.  
>
> **These files are NOT encrypted at rest by the plugin.**  
>
> From version 2.0.0, notes are end-to-end encrypted until they reach your device: the Satset server never sees your passphrase or the unwrapped data key. Once notes reach your device, the plugin decrypts them and writes plaintext Markdown files.  
>
> If you require security for your local notes, you **must** use full-disk encryption (e.g., BitLocker, FileVault, LUKS) or an encrypted container (e.g., VeraCrypt) for your Obsidian vault.  
>
> For a detailed explanation, see [Security Overview](docs/SECURITY_OVERVIEW.md).

From version 2.0.0:

- Notes are end-to-end encrypted in the Satset web app with **AES-GCM 256-bit** under a random data key; the server stores encrypted notes only as ciphertext, plus that data key wrapped by a key derived from your encryption passphrase (**PBKDF2-SHA256, 600,000 iterations**)
- The plugin uses a **read key** (an API key that can only read your notes) to fetch ciphertext and the wrapped data key, then unwraps and decrypts on your device with your passphrase
- Your passphrase is saved in the plugin's `data.json`, so anyone with a copy of your vault folder can read every synced note
- The plugin sends requests only to the Satset server URL in its settings (default `https://satset.belajarcarabelajar.com`), over HTTPS (plain HTTP is accepted only for `localhost` and `127.0.0.1`)
- No third-party servers or analytics are involved

## 🏗 How It Works

```text
Satset Web App (encrypts) → Satset server (ciphertext only) → Obsidian Plugin (decrypts locally) → Markdown files
```

1. Plugin authenticates with your read key
2. Fetches the wrapped data key once and unlocks it with your passphrase
3. Fetches notes changed since the last sync and decrypts them locally
4. Writes notes as `.md` files with YAML frontmatter, and removes files whose notes were deleted in Satset (a file you edited locally is kept as a conflict copy)

## 🔧 Troubleshooting

### "read key invalid, revoked or expired"

The read key was mistyped, revoked, or has expired. Create a new read key on the Satset Integrations page (**Buat Key Baca**), then **Disconnect** and **Connect** again with it.

### "this key cannot read notes: create a read key in Satset Integrations"

The key you pasted is an agent key, which can only write to the inbox. Create a read key with **Buat Key Baca** on the Integrations page and use that instead.

### "Obsidian sync needs a Pro or Team plan"

Sync is available on the Satset Pro and Team plans. Upgrade the account in Satset, then sync again.

### "Wrong encryption passphrase"

The passphrase does not unlock your data key, so nothing was written. Enter the passphrase you use in the Satset web app. If you changed it there, update it in the plugin too.

### "set an encryption passphrase in the Satset web app"

Your account has no encryption key yet. Set an encryption passphrase in the Satset web app, then connect again.

### "finish the encryption migration in the Satset web app"

Some notes are still in an older encryption format. They are not written to the vault and are fetched again on every sync. Open the Satset web app and let it finish the encryption migration.

### "rate limited, continuing next sync"

A read key may make 30 requests per minute. A very large first sync can reach that limit; the notes synced so far are kept and the next sync continues from there.

### Sync Completes But Notes Are Missing

- Archived notes are synced too and carry `archived: true` in their frontmatter, so look for them in the sync folder
- Try **Force Full Resync** to re-download all notes from scratch
- Verify you are connected with the correct account

### Plugin Not Appearing After Manual Install

- Ensure the folder is named exactly `satset-sync` (not `satset-obsidian-sync`)
- Verify all three files (`main.js`, `manifest.json`, `styles.css`) are present
- Restart Obsidian completely and enable the plugin in **Settings** → **Community plugins** → **Installed plugins** (it is not listed under **Browse** yet)

## ❓ FAQ

**Q: Will editing/deleting notes in Obsidian affect my Satset data?**  
A: **No.** Sync is one-way (Satset → Obsidian). Your original notes are always safe.

**Q: What happens if I sync again?**  
A: Only notes changed since the last sync are downloaded. Existing files are updated in place, renamed when the title changed, and removed when the note was deleted in Satset (a file you edited locally is kept as a conflict copy).

**Q: Are my notes encrypted in Obsidian?**  
A: **No.** Notes are decrypted by the plugin and stored as plaintext Markdown files. Use full-disk encryption on your device for local security. See [Security Overview](docs/SECURITY_OVERVIEW.md).

**Q: What is stored in `data.json`?**  
A: The server URL, your read key, **your encryption passphrase in plaintext**, your account email, the sync folder and interval, the sync position, and a hash of each synced note. This file persists across plugin updates. Keep it out of cloud sync and backups you do not control.

## 🛠 Development

```bash
# Install dependencies
npm install

# Build the plugin
npm run build

# Watch for changes during development
npm run dev
```

## 📄 License

[MIT](LICENSE)

## 🔗 Links

- [Satset Note-taking](https://satset-notetaking.pages.dev) — The web app
- [GitHub Repository](https://github.com/belajarcarabelajar/satset-obsidian-sync) — Source code & issues
- [Security Overview](docs/SECURITY_OVERVIEW.md) — Detailed security documentation
