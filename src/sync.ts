/**
 * Satset Sync - Sync Service
 *
 * Reads notes from the Satset sync API with a read key, decrypts them on this device
 * with the user's passphrase, and writes them as Markdown files into the vault.
 *
 * Smart Sync: satset_id in frontmatter prevents duplicates and follows renames; a keyset
 * cursor "<updated_at>|<id>" makes each run fetch only what changed.
 *
 * Deletion: after paging, the id list of the account decides which local files are gone.
 */
import { Notice, TFile, TFolder, normalizePath } from "obsidian";
import type { App } from "obsidian";
import type { SatsetSyncSettings } from "./settings";
import { NotV3Error, UserKey, WrongPassphraseError, decryptField, unwrapDek } from "./crypto";
import { ApiError, Transport, apiErrorMessage, apiGet, obsidianTransport } from "./api";
import {
    PermanentError,
    extractFrontmatterValue,
    renameFrontmatterKey,
    sanitizeFilename,
    yamlQuote,
} from "./util";

// ── Paging Constants ──
const MAX_PAGES = 1000;

// ── Interfaces ──
export interface SyncHost {
    settings: SatsetSyncSettings;
    saveSettings(): Promise<void>;
    app: Pick<App, "vault" | "fileManager">;
}

export type { HttpRequest, HttpResponse, Transport } from "./api";

export interface SyncDeps {
    transport?: Transport;
    sleep?: (ms: number) => Promise<void>;
}

interface SatsetNote {
    id: string;
    title: string;
    content: string | null;
    labels: string[] | null;
    pinned: boolean | null;
    archived: boolean | null;
    encrypted: boolean | null;
    created_at: string;
    updated_at: string;
    timestamp: number;
}

interface KeyResponse extends UserKey {
    email: string | null;
}

interface NotesPage {
    notes?: SatsetNote[];
    next?: string | null;
}

interface RunCounts {
    created: number;
    updated: number;
    renamed: number;
    skipped: number;
    notV3: number;
    decryptFailed: number;
    failed: number;
}

function describeError(error: unknown): string {
    if (error instanceof WrongPassphraseError) {
        return "Wrong encryption passphrase. Check it in the Satset Sync settings.";
    }
    return error instanceof Error ? error.message : String(error);
}

const cursorOf = (note: SatsetNote): string => note.updated_at + "|" + note.id;

const plural = (n: number, word: string): string => n + " " + word + (n > 1 ? "s" : "");

// ── Main Service ──
export class SyncService {
    private host: SyncHost;
    private transport: Transport;
    private sleep: (ms: number) => Promise<void>;

    /** Unwrapped data key for this session, valid only for the inputs it was unwrapped from. */
    private dekCache: { id: string; dek: CryptoKey } | null = null;

    // In-memory index: satset_id -> file path (built on each sync)
    private idToFileMap: Map<string, string> = new Map();

    /** True while a sync run is in progress; a second run would race on the same files. */
    private syncing = false;

    /** Number of consecutive sync failures. Reset to 0 on successful sync. */
    public consecutiveFailures = 0;

    constructor(host: SyncHost, deps: SyncDeps = {}) {
        this.host = host;
        this.transport = deps.transport ?? obsidianTransport;
        this.sleep = deps.sleep ?? ((ms: number) => new Promise(resolve => setTimeout(resolve, ms)));
    }

    /** Drop the cached data key, for a changed read key or passphrase. */
    forgetKey(): void {
        this.dekCache = null;
    }

    private request(path: string): Promise<unknown> {
        return apiGet(path, this.host.settings, this.transport, this.sleep);
    }

    /** Fetch the wrapped data key and unwrap it with the passphrase. Throws WrongPassphraseError. */
    private async unlock(): Promise<{ email: string; dek: CryptoKey }> {
        const key = await this.request("key") as KeyResponse;
        const { apiKey, passphrase } = this.host.settings;
        if (!passphrase) throw new PermanentError("Encryption passphrase not set. Enter it in the Satset Sync settings.");

        // A passphrase change on the web rewraps the key, so the blob is part of the identity.
        const id = [apiKey, passphrase, key.key_id, key.pass_salt, key.kdf_iterations, key.wrapped_dek_pass].join("\n");
        if (this.dekCache?.id !== id) {
            this.dekCache = null;
            this.dekCache = { id, dek: await unwrapDek(key, passphrase) };
        }
        return { email: key.email ?? "", dek: this.dekCache.dek };
    }

    /** Store the account email; another account starts its sync history from scratch. */
    private rememberAccount(email: string): void {
        const settings = this.host.settings;
        if (settings.email && email && settings.email !== email) {
            settings.cursor = "";
            settings.syncedFiles = {};
        }
        settings.email = email;
    }

    /** Connect: check the read key and the passphrase against the server. */
    async connect(): Promise<boolean> {
        try {
            const { email } = await this.unlock();
            this.rememberAccount(email);
            await this.host.saveSettings();
            this.consecutiveFailures = 0;
            new Notice("Connected as " + (email || "your Satset account"));
            return true;
        } catch (error: unknown) {
            this.consecutiveFailures++;
            new Notice("Connection failed: " + describeError(error));
            console.log("[Satset Sync] Connection error:", error);
            return false;
        }
    }

    /** Disconnect: clear the read key, passphrase, account and the sync history tied to it. */
    async disconnect(): Promise<void> {
        const settings = this.host.settings;
        settings.apiKey = "";
        settings.passphrase = "";
        settings.email = "";
        // Without this reset the next account would start from the old cursor and miss its older notes.
        settings.cursor = "";
        settings.syncedFiles = {};
        this.idToFileMap.clear();
        this.dekCache = null;
        this.consecutiveFailures = 0;
        await this.host.saveSettings();
        new Notice("Disconnected.");
    }

    /** Build an index of satset_id -> filePath by scanning the sync folder. */
    private async buildIdIndex(syncFolder: string): Promise<void> {
        this.idToFileMap.clear();
        const vault = this.host.app.vault;
        const normalizedFolder = normalizePath(syncFolder);
        const folder = vault.getAbstractFileByPath(normalizedFolder);

        if (!folder || !(folder instanceof TFolder)) {
            return; // Folder doesn't exist yet, no files to index
        }

        const files = vault.getMarkdownFiles().filter(f => f.path.startsWith(normalizedFolder + "/"));

        for (const file of files) {
            try {
                const content = await vault.cachedRead(file);
                const satsetId = extractFrontmatterValue(content, "satset_id");
                if (satsetId) {
                    this.idToFileMap.set(satsetId, file.path);
                }
            } catch {
                // Skip unreadable files
            }
        }
    }

    /**
     * Main sync function. Only one run at a time: a second call returns at once.
     * `silent` hides the "already running" Notice, for the auto-sync timer.
     */
    async syncNotes(options: { silent?: boolean } = {}): Promise<void> {
        if (!this.host.settings.apiKey || !this.host.settings.passphrase) {
            new Notice("Please connect with a read key and your encryption passphrase first.");
            return;
        }

        if (this.syncing) {
            if (!options.silent) new Notice("Sync already running");
            return;
        }

        this.syncing = true;
        try {
            await this.runSync();
        } finally {
            this.syncing = false;
        }
    }

    private async runSync(): Promise<void> {
        try {
            // Nothing is written before the passphrase is proven right.
            const { email, dek } = await this.unlock();
            this.rememberAccount(email);

            const { syncFolder } = this.host.settings;
            await this.buildIdIndex(syncFolder);

            new Notice("Syncing notes...");
            await this.ensureFolder(syncFolder);

            const counts: RunCounts = { created: 0, updated: 0, renamed: 0, skipped: 0, notV3: 0, decryptFailed: 0, failed: 0 };
            const paging = await this.pullNotes(dek, syncFolder, counts);

            if (counts.notV3 > 0) {
                new Notice(plural(counts.notV3, "note") + " not synced: finish the encryption migration in the Satset web app.");
            }
            if (counts.decryptFailed > 0) {
                new Notice(plural(counts.decryptFailed, "note") + " could not be decrypted. Will retry on the next sync.");
            }

            let reconciled: { deleted: number; kept: number } | null = null;
            if (paging === "done") {
                reconciled = await this.reconcile();
                if (reconciled === null) new Notice("Deletion check failed, will retry");
            } else if (paging === "rate_limited") {
                new Notice(apiErrorMessage(429, "rate_limited"));
            }
            await this.host.saveSettings();

            // Sync run finished: reset failure counter
            this.consecutiveFailures = 0;

            const parts: string[] = [];
            if (counts.created > 0) parts.push(counts.created + " created");
            if (counts.updated > 0) parts.push(counts.updated + " updated");
            if (counts.renamed > 0) parts.push(counts.renamed + " renamed");
            if (counts.skipped > 0) parts.push(counts.skipped + " skipped");
            if (reconciled && reconciled.deleted > 0) parts.push(reconciled.deleted + " deleted");
            if (reconciled && reconciled.kept > 0) parts.push(reconciled.kept + " kept as conflict");
            if (counts.decryptFailed > 0) parts.push(counts.decryptFailed + " errors");
            if (counts.failed > 0) parts.push(counts.failed + " failed");
            const held = counts.notV3 + counts.decryptFailed + counts.failed;
            if (held > 0) parts.push(held + " held");

            if (parts.length === 0 && reconciled !== null) {
                new Notice("Already up to date.");
            } else {
                new Notice("Sync complete: " + (parts.join(", ") || "no changes"));
            }
        } catch (error: unknown) {
            this.consecutiveFailures++;
            console.log("[Satset Sync] Sync error (failure #" + this.consecutiveFailures + "):", error);
            new Notice("Sync error: " + describeError(error));
        }
    }

    /**
     * Page through notes after the saved cursor. The saved cursor only moves over notes
     * processed before the first held one, so the next run fetches every held note again.
     * Progress is saved after each page, so an error on a later page keeps the earlier ones.
     */
    private async pullNotes(
        dek: CryptoKey, syncFolder: string, counts: RunCounts
    ): Promise<"done" | "rate_limited" | "paused"> {
        const settings = this.host.settings;
        let after = settings.cursor;
        let holding = false;

        for (let page = 1; ; page++) {
            if (page > MAX_PAGES) {
                new Notice("Sync paused after " + MAX_PAGES + " pages. Run sync again to continue.");
                return "paused";
            }

            let result: NotesPage;
            try {
                result = await this.request("notes" + (after ? "?after=" + encodeURIComponent(after) : "")) as NotesPage;
            } catch (error: unknown) {
                if (error instanceof ApiError && error.status === 429) return "rate_limited";
                throw error;
            }
            const notes = Array.isArray(result.notes) ? result.notes : [];

            for (const note of notes) {
                const kept = await this.syncOneNote(note, dek, syncFolder, counts);
                if (!kept) holding = true;
                else if (!holding) settings.cursor = cursorOf(note);

                // Batch save settings (every 10 items) to persist hashes
                if ((counts.created + counts.updated + counts.renamed + counts.skipped) % 10 === 0) {
                    await this.host.saveSettings();
                }
            }
            await this.host.saveSettings();

            const next = typeof result.next === "string" && result.next ? result.next : null;
            if (next === null || notes.length === 0) return "done";
            if (next === after) {
                // A page whose next cursor is the one just asked for would be fetched again forever.
                new Notice("Sync paused: the server returned the same page again. Run sync again later.");
                return "paused";
            }
            after = next;
            new Notice("Syncing... (processed " + (counts.created + counts.updated + counts.skipped + counts.renamed) + " notes)");
        }
    }

    /** Decrypt and write one note. Returns false when the note is held for the next run. */
    private async syncOneNote(
        note: SatsetNote, dek: CryptoKey, syncFolder: string, counts: RunCounts
    ): Promise<boolean> {
        let title: string;
        let content: string;
        try {
            title = await decryptField(note.title, dek);
            content = await decryptField(note.content, dek);
        } catch (err: unknown) {
            // Nothing is written, so an existing local copy stays as it is.
            console.log("[Satset Sync] Decrypt failed for " + note.id + ":", err);
            if (err instanceof NotV3Error) counts.notV3++;
            else counts.decryptFailed++;
            return false;
        }

        // One bad note must not stop the others: it is counted, held and retried next sync.
        try {
            const result = await this.writeNoteSmartSync({ ...note, title, content }, syncFolder);
            counts[result]++;
            return true;
        } catch (err: unknown) {
            console.log("[Satset Sync] Could not write note " + note.id + ":", err);
            counts.failed++;
            return false;
        }
    }

    /**
     * Remove local files whose note id is no longer on the server. A file edited since its
     * last sync is kept as a conflict copy instead. Returns null when the id list could not
     * be fetched; then nothing is deleted.
     */
    private async reconcile(): Promise<{ deleted: number; kept: number } | null> {
        let ids: Set<string>;
        try {
            const result = await this.request("ids") as { ids?: unknown };
            if (!Array.isArray(result.ids)) throw new PermanentError("Unexpected id list response.");
            ids = new Set(result.ids.filter((id): id is string => typeof id === "string"));
        } catch (error: unknown) {
            console.log("[Satset Sync] Deletion check failed:", error);
            return null;
        }

        // An empty list against a vault that holds synced notes is more likely a server fault than a
        // deliberate delete of every note, so nothing is trashed.
        if (ids.size === 0 && this.idToFileMap.size > 0) {
            new Notice("Satset listed no notes, so no synced file was deleted. If you removed every note on purpose, delete the files by hand.");
            return null;
        }

        const vault = this.host.app.vault;
        let deletedCount = 0;
        let keptCount = 0;

        for (const [noteId, existingPath] of [...this.idToFileMap]) {
            if (ids.has(noteId)) continue;

            const file = vault.getAbstractFileByPath(existingPath);
            if (!(file instanceof TFile)) continue;

            try {
                // A missing hash means the last synced state is unknown, so the file is kept too.
                const localHash = await this.computeBodyHash(await vault.read(file));
                if (localHash !== this.host.settings.syncedFiles[noteId]) {
                    const basename = file.basename;
                    const conflictFilename = await this.backupAsConflict(file);
                    new Notice('"' + basename + '" was deleted on the web but edited here. \nKept as "' + conflictFilename + '".');

                    this.idToFileMap.delete(noteId);
                    delete this.host.settings.syncedFiles[noteId];
                    keptCount++;
                    continue;
                }

                await this.host.app.fileManager.trashFile(file);

                this.idToFileMap.delete(noteId);
                delete this.host.settings.syncedFiles[noteId];

                deletedCount++;
                console.debug("[Satset Sync] Deleted note: " + existingPath);
            } catch (err: unknown) {
                console.log("[Satset Sync] Failed to delete " + existingPath + ":", err);
            }
        }

        if (deletedCount > 0) {
            new Notice(plural(deletedCount, "deleted note") + " moved to trash.");
        }
        if (deletedCount > 0 || keptCount > 0) {
            await this.host.saveSettings();
        }

        return { deleted: deletedCount, kept: keptCount };
    }

    /**
     * Move a locally edited file aside as "<name> (Conflict <time>).md" and detach it
     * from its note id, so the id index never maps the backup. Returns the new file name.
     */
    private async backupAsConflict(file: TFile): Promise<string> {
        const vault = this.host.app.vault;
        const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
        const conflictFilename = `${file.basename} (Conflict ${timestamp}).md`;
        const conflictPath = normalizePath(`${file.parent?.path}/${conflictFilename}`);

        await vault.rename(file, conflictPath);

        const conflictFile = vault.getAbstractFileByPath(conflictPath);
        if (conflictFile instanceof TFile) {
            const conflictContent = await vault.read(conflictFile);
            // Frontmatter only: a "satset_id:" line in the body is the user's text.
            await vault.modify(
                conflictFile,
                renameFrontmatterKey(conflictContent, "satset_id", "satset_conflict_of")
            );
        }
        return conflictFilename;
    }

    /**
     * Smart Sync write logic with ONE-WAY SYNC PROTECTION.
     */
    private async writeNoteSmartSync(
        note: SatsetNote, folderPath: string
    ): Promise<"created" | "updated" | "renamed" | "skipped"> {
        const vault = this.host.app.vault;
        const title = this.sanitizeFilename(note.title || "Untitled");
        const content = this.noteToMarkdown(note);
        const serverHash = await this.computeBodyHash(content);

        const existingPath = this.idToFileMap.get(note.id);

        if (existingPath) {
            const existingFile = vault.getAbstractFileByPath(existingPath);
            if (existingFile instanceof TFile) {
                const existingContent = await vault.read(existingFile);

                const existingUpdatedAt = this.extractFrontmatterValue(existingContent, "updated_at");
                if (existingUpdatedAt && existingUpdatedAt >= note.updated_at) {
                    if (!this.host.settings.syncedFiles[note.id]) {
                        const localHash = await this.computeBodyHash(existingContent);
                        this.host.settings.syncedFiles[note.id] = localHash;
                    }
                    return "skipped";
                }

                const localHash = await this.computeBodyHash(existingContent);
                const lastSyncedHash = this.host.settings.syncedFiles[note.id];

                const isDirty = lastSyncedHash
                    ? localHash !== lastSyncedHash
                    : localHash !== serverHash;

                if (isDirty) {
                    const basename = existingFile.basename;
                    const conflictFilename = await this.backupAsConflict(existingFile);
                    new Notice(`Conflict detected: ${basename}. \nLocal changes backed up to "${conflictFilename}".`);

                    let targetPath = normalizePath(`${folderPath}/${title}.md`);
                    targetPath = await this.getUniquePath(targetPath, note.id);

                    await vault.create(targetPath, content);
                    this.idToFileMap.set(note.id, targetPath);
                    this.host.settings.syncedFiles[note.id] = serverHash;
                    return "updated";
                }

                let targetPath = normalizePath(`${folderPath}/${title}.md`);

                if (existingFile.path !== targetPath) {
                    targetPath = await this.getUniquePath(targetPath, note.id);
                    try {
                        await vault.rename(existingFile, targetPath);
                        const renamedFile = vault.getAbstractFileByPath(targetPath);
                        if (renamedFile instanceof TFile) {
                            await vault.modify(renamedFile, content);
                        }
                        this.idToFileMap.set(note.id, targetPath);
                        this.host.settings.syncedFiles[note.id] = serverHash;
                        return "renamed";
                    } catch (err: unknown) {
                        console.log(`[Satset Sync] Rename failed for ${note.id}, updating in place:`, err);
                        await vault.modify(existingFile, content);
                        this.host.settings.syncedFiles[note.id] = serverHash;
                        return "updated";
                    }
                }

                await vault.modify(existingFile, content);
                this.host.settings.syncedFiles[note.id] = serverHash;
                return "updated";
            }
        }

        let targetPath = normalizePath(`${folderPath}/${title}.md`);
        targetPath = await this.getUniquePath(targetPath, note.id);

        await vault.create(targetPath, content);
        this.idToFileMap.set(note.id, targetPath);
        this.host.settings.syncedFiles[note.id] = serverHash;
        return "created";
    }

    private async getUniquePath(basePath: string, noteId: string): Promise<string> {
        const vault = this.host.app.vault;
        let candidatePath = basePath;
        let counter = 1;

        while (true) {
            const file = vault.getAbstractFileByPath(candidatePath);
            if (!file) {
                return candidatePath;
            }

            if (file instanceof TFile) {
                try {
                    const content = await vault.cachedRead(file);
                    const existingId = this.extractFrontmatterValue(content, "satset_id");
                    if (existingId === noteId) {
                        return candidatePath;
                    }
                } catch {
                    // Can't read? Treat as taken.
                }
            }

            const extIndex = basePath.lastIndexOf(".");
            const base = extIndex > -1 ? basePath.substring(0, extIndex) : basePath;
            const ext = extIndex > -1 ? basePath.substring(extIndex) : "";
            candidatePath = `${base} (${counter})${ext}`;
            counter++;
        }
    }

    private noteToMarkdown(note: SatsetNote): string {
        const fm: string[] = ["---"];
        fm.push(`satset_id: ${yamlQuote(note.id)}`);
        fm.push(`created_at: ${yamlQuote(note.created_at)}`);
        fm.push(`updated_at: ${yamlQuote(note.updated_at)}`);

        if (note.labels && note.labels.length > 0) {
            fm.push("tags:");
            for (const label of note.labels) fm.push(`  - ${yamlQuote(label)}`);
        }
        if (note.pinned) fm.push("pinned: true");
        if (note.archived) fm.push("archived: true");

        fm.push("---");
        fm.push("");

        const content = note.content || "";
        return fm.join("\n") + `${content}\n`;
    }

    private sanitizeFilename(title: string): string {
        return sanitizeFilename(title);
    }

    private extractFrontmatterValue(content: string, key: string): string | null {
        return extractFrontmatterValue(content, key);
    }

    private async ensureFolder(path: string): Promise<void> {
        const vault = this.host.app.vault;
        const normalizedPath = normalizePath(path);
        if (!vault.getAbstractFileByPath(normalizedPath)) {
            await vault.createFolder(normalizedPath);
        }
    }

    private extractBody(content: string): string {
        const match = content.match(/^---\n[\s\S]*?\n---\n([\s\S]*)$/);
        return match ? match[1] : content;
    }

    private async computeBodyHash(content: string): Promise<string> {
        const body = this.extractBody(content);
        const normalized = body.replace(/\r\n/g, "\n");
        const encoder = new TextEncoder();
        const data = encoder.encode(normalized);
        const hashBuffer = await crypto.subtle.digest("SHA-256", data);
        const hashArray = Array.from(new Uint8Array(hashBuffer));
        return hashArray.map(b => b.toString(16).padStart(2, "0")).join("");
    }
}
