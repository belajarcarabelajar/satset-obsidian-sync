> **Port in progress (December 2026).** Version 1.3.0 and older no longer work: they call a sync server that was shut down when Satset moved to Cloudflare. Version 2.0.0 is being ported to the current Satset API and is not released yet.
>
> Until then, to move a note into Obsidian, open it in Satset, use **Export Note** (Ctrl+E), and save the file as `.md` in your vault. An exported file is plain text on your disk, so keep the vault on an encrypted drive.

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

1. Open the [latest release](https://github.com/belajarcarabelajar/satset-obsidian-sync/releases/latest) and download these three files:
   - `main.js`
   - `manifest.json`
   - `styles.css`
2. Create the plugin folder (if it doesn't exist). Its name is the plugin `id` from `manifest.json`, which is `satset-sync`:  
   `<your-vault>/.obsidian/plugins/satset-sync/`
3. Copy the three files into that folder
4. Restart Obsidian
5. Open **Settings** → **Community plugins**, turn on community plugins if asked, and enable **Satset Sync** under **Installed plugins**
6. Go to **Settings** → **Satset Sync** and enter your **API Key** (see [Getting Started](#-getting-started))
7. Click **Connect** and verify the status shows "Connected"

> [!NOTE]
> The plugin stores its configuration in `data.json` inside the plugin folder.  
> If you update the plugin files manually, the old `data.json` is preserved — which means **previously saved settings (including API keys) will persist**.  
> If you experience authentication errors (e.g., 401) after an update, check that the `apiKey` value in `data.json` is correct, or delete `data.json` to reset all settings.

### From Community Plugins (Pending Review)

Satset Sync is pending review for the Obsidian Community Plugins directory, so it cannot be installed from **Browse** yet. Use the manual installation above until it is listed.

## 🚀 Getting Started

### 1. Create a Satset Account

If you don't have one, sign up at [satset-notetaking.pages.dev](https://satset-notetaking.pages.dev).

### 2. Get Your API Key

1. Log in to [Satset Note-taking](https://satset-notetaking.pages.dev)
2. Go to **Settings** → **API Keys**
3. Generate a new API key and copy it

> **Important**: Keep your API key secure. Do not share it publicly.

### 3. Connect in Obsidian

1. Open **Settings** → **Satset Sync**
2. Paste your **API Key** into the API Key field
3. Click **Connect**
4. You should see **✅ Connected as <your-email@example.com>**

> **Note**: Your API key is stored locally in the plugin's `data.json` file. It is never sent to any third-party service.

### 4. Sync Your Notes

- Click the 🔄 icon in the left ribbon, or
- Use the command palette: `Satset Sync: Sync notes from Satset`

Your notes will appear in the `Satset/` folder (configurable in settings).

## ⚙️ Settings

| Setting | Description | Default |
| :--- | :--- | :--- |
| **API Key** | Your Satset API key for authentication | — |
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

- Notes are end-to-end encrypted in the Satset web app with **AES-GCM 256-bit** under a random data key; the server stores only ciphertext and that data key wrapped by a key derived from your encryption passphrase (**PBKDF2-SHA256, 600,000 iterations**)
- The plugin uses a **read key** (an API key that can only read your notes) to fetch ciphertext and the wrapped data key, then unwraps and decrypts on your device with your passphrase
- Your passphrase is saved in the plugin's `data.json`, so anyone with a copy of your vault folder can read every synced note
- The plugin sends requests only to the Satset server URL in its settings (default `https://satset.belajarcarabelajar.com`), over HTTPS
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

### 401 Unauthorized Error on Connect

**Cause**: The API key stored in `data.json` is invalid or outdated.

**Fix**:

1. Close Obsidian completely (check Task Manager / System Tray)
2. Navigate to `<your-vault>/.obsidian/plugins/satset-sync/`
3. Open `data.json` in a text editor
4. Verify the `apiKey` field contains your current, valid API key
5. Save the file, then reopen Obsidian
6. Go to **Settings** → **Satset Sync** → **Connect**

Alternatively, delete `data.json` entirely to reset all plugin settings, then reconfigure.

### "Decrypt failed" on Some Notes

A small number of notes may have been created with a different encryption format. This is rare and won't affect other notes. These notes will be skipped during sync.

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
A: Only notes updated since the last sync are downloaded. Existing files with matching titles are updated in-place.

**Q: Are my notes encrypted in Obsidian?**  
A: **No.** Notes are decrypted by the plugin and stored as plaintext Markdown files. Use full-disk encryption on your device for local security. See [Security Overview](docs/SECURITY_OVERVIEW.md).

**Q: What is stored in `data.json`?**  
A: Your plugin configuration including API key, sync folder, sync interval, last sync timestamp, and authentication tokens. This file persists across plugin updates.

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
