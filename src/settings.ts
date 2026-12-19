/**
 * Satset Sync - Settings
 *
 * Defines the plugin settings, their migration from data.json, and the Settings Tab UI.
 */
import { App, PluginSettingTab, Setting, Notice, ButtonComponent, TextComponent } from "obsidian";
import type SatsetSyncPlugin from "./main";

export interface SatsetSyncSettings {
    /** Satset server the sync API is read from */
    serverUrl: string;

    /** Read key (API key with the notes:read scope) */
    apiKey: string;

    /** Encryption passphrase that unwraps the data key; stored in data.json in plaintext */
    passphrase: string;

    /** Account email reported by the key route */
    email: string;

    /** Folder inside the vault where synced notes are stored */
    syncFolder: string;

    /** Auto-sync interval in minutes (0 = manual only) */
    syncIntervalMinutes: number;

    /** Keyset position "<updated_at>|<id>" of the last note synced; empty = from the start */
    cursor: string;

    /** Map of satset_id -> SHA-256 hash of the content (excluding frontmatter) */
    syncedFiles: Record<string, string>;
}

export const DEFAULT_SETTINGS: SatsetSyncSettings = {
    serverUrl: "https://satset.belajarcarabelajar.com",
    apiKey: "",
    passphrase: "",
    email: "",
    syncFolder: "Satset",
    syncIntervalMinutes: 5,
    cursor: "",
    syncedFiles: {},
};

/** Longest auto-sync interval accepted, in minutes (one day). */
export const MAX_SYNC_INTERVAL_MINUTES = 1440;

/**
 * Normalize an auto-sync interval read from the settings field or data.json.
 * Anything that is not a finite number becomes the default of 5 minutes.
 */
export function clampSyncIntervalMinutes(value: unknown): number {
    if (typeof value !== "number" || !Number.isFinite(value)) return 5;
    return Math.min(MAX_SYNC_INTERVAL_MINUTES, Math.max(0, Math.floor(value)));
}

/** 1.x saved its whole settings object, so every 1.x data.json has both of these fields. */
const LEGACY_FIELDS = ["userId", "lastSyncTime"];

/**
 * Build settings from a data.json value. Unknown fields are dropped. A 1.x file keeps its folder,
 * interval and hashes but loses its key, email and history, because a key of the retired
 * sync server cannot read the current API.
 */
export function migrateSettings(data: unknown): SatsetSyncSettings {
    const raw = (typeof data === "object" && data !== null ? data : {}) as Record<string, unknown>;
    const legacy = LEGACY_FIELDS.some((field) => field in raw);
    const text = (field: keyof SatsetSyncSettings, fallback: string): string => {
        const value = raw[field];
        return typeof value === "string" ? value : fallback;
    };
    const syncedFiles: Record<string, string> = {};
    if (typeof raw.syncedFiles === "object" && raw.syncedFiles !== null) {
        for (const [id, hash] of Object.entries(raw.syncedFiles as Record<string, unknown>)) {
            if (typeof hash === "string") syncedFiles[id] = hash;
        }
    }
    return {
        serverUrl: text("serverUrl", DEFAULT_SETTINGS.serverUrl),
        apiKey: legacy ? "" : text("apiKey", ""),
        passphrase: legacy ? "" : text("passphrase", ""),
        email: legacy ? "" : text("email", ""),
        syncFolder: text("syncFolder", DEFAULT_SETTINGS.syncFolder) || DEFAULT_SETTINGS.syncFolder,
        // data.json can be edited by hand, so the stored interval is not trusted.
        syncIntervalMinutes: clampSyncIntervalMinutes(raw.syncIntervalMinutes ?? DEFAULT_SETTINGS.syncIntervalMinutes),
        cursor: legacy ? "" : text("cursor", ""),
        syncedFiles,
    };
}

export class SatsetSyncSettingTab extends PluginSettingTab {
    plugin: SatsetSyncPlugin;

    constructor(app: App, plugin: SatsetSyncPlugin) {
        super(app, plugin);
        this.plugin = plugin;
    }

    display(): void {
        const { containerEl } = this;
        containerEl.empty();

        // Note: Obsidian guidelines discourage a top-level heading like "General" or
        // "Settings" when there is only one logical group. We skip an umbrella heading
        // and go straight to the meaningful section headings below.

        // --- Authentication Section ---
        new Setting(containerEl).setName("Authentication").setHeading();

        const { apiKey, passphrase, email } = this.plugin.settings;
        const isConnected = !!apiKey && !!passphrase && !!email;

        if (isConnected) {
            const statusDiv = containerEl.createDiv({ cls: "satset-status-connected" });
            statusDiv.createEl("p", {
                text: `✅ Connected as ${email}`,
            });

            new Setting(containerEl)
                .setName("Disconnect")
                .setDesc("Remove the read key and passphrase and reset sync history. Notes already in your vault are kept.")
                .addButton((button: ButtonComponent) =>
                    button
                        .setButtonText("Disconnect")
                        .setWarning()
                        .onClick(async () => {
                            await this.plugin.syncService.disconnect();
                            // The read key is gone now, so this stops the timer.
                            this.plugin.restartAutoSync();
                            this.display();
                        })
                );
        } else {
            new Setting(containerEl)
                .setName("Server URL")
                .setDesc("Your Satset server. Change it only if you host Satset yourself.")
                .addText((text: TextComponent) =>
                    text
                        .setPlaceholder("https://satset.belajarcarabelajar.com")
                        .setValue(this.plugin.settings.serverUrl)
                        .onChange(async (value: string) => {
                            this.plugin.settings.serverUrl = value.trim();
                            await this.plugin.saveSettings();
                        })
                );

            new Setting(containerEl)
                .setName("Read key")
                .setDesc("Create a read key in Satset on the Integrations page (Buat Key Baca).")
                .addText((text: TextComponent) => {
                    text.inputEl.type = "password";
                    text.inputEl.addClass("satset-api-key-input");
                    text
                        .setValue(this.plugin.settings.apiKey)
                        .onChange(async (value: string) => {
                            this.plugin.settings.apiKey = value.trim();
                            this.plugin.syncService.forgetKey();
                            await this.plugin.saveSettings();
                        });
                });

            new Setting(containerEl)
                .setName("Encryption passphrase")
                .setDesc("The passphrase you set in the Satset web app. Stored in plaintext in this plugin's data.json.")
                .addText((text: TextComponent) => {
                    text.inputEl.type = "password";
                    text
                        .setValue(this.plugin.settings.passphrase)
                        .onChange(async (value: string) => {
                            this.plugin.settings.passphrase = value;
                            this.plugin.syncService.forgetKey();
                            await this.plugin.saveSettings();
                        });
                });

            new Setting(containerEl)
                .setName("Connect")
                .addButton((button: ButtonComponent) =>
                    button
                        .setButtonText("Connect")
                        .setCta()
                        .onClick(async () => {
                            if (!this.plugin.settings.apiKey || !this.plugin.settings.passphrase) {
                                new Notice("Please enter a read key and your encryption passphrase first.");
                                return;
                            }
                            button.setButtonText("Connecting...");
                            button.setDisabled(true);
                            const success = await this.plugin.syncService.connect();
                            if (success) {
                                // At load the key was empty, so no timer exists yet.
                                this.plugin.restartAutoSync();
                                this.display();
                            } else {
                                button.setButtonText("Connect");
                                button.setDisabled(false);
                            }
                        })
                );
        }

        // --- Sync Configuration ---
        new Setting(containerEl).setName("Sync configuration").setHeading();

        new Setting(containerEl)
            .setName("Sync folder")
            .setDesc("The folder inside your vault where Satset notes will be saved.")
            .addText((text: TextComponent) =>
                text
                    .setPlaceholder("Satset")
                    .setValue(this.plugin.settings.syncFolder)
                    .onChange(async (value: string) => {
                        this.plugin.settings.syncFolder = value.trim() || "Satset";
                        await this.plugin.saveSettings();
                    })
            );

        new Setting(containerEl)
            .setName("Auto-sync interval (minutes)")
            .setDesc("How often to automatically sync. Set to 0 to disable auto-sync.")
            .addText((text: TextComponent) =>
                text
                    .setPlaceholder("5")
                    .setValue(String(this.plugin.settings.syncIntervalMinutes))
                    .onChange(async (value: string) => {
                        const num = parseInt(value, 10);
                        this.plugin.settings.syncIntervalMinutes = clampSyncIntervalMinutes(num);
                        await this.plugin.saveSettings();
                        this.plugin.restartAutoSync();
                    })
            );

        new Setting(containerEl)
            .setName("Force full resync")
            .setDesc("Clear sync history and re-download all notes.")
            .addButton((button: ButtonComponent) =>
                button
                    .setButtonText("Reset sync history")
                    .setWarning()
                    .onClick(async () => {
                        this.plugin.settings.cursor = "";
                        this.plugin.settings.syncedFiles = {};
                        await this.plugin.saveSettings();
                        this.display();
                        new Notice("History cleared. Click 'Sync now' to re-download all notes.");
                    })
            );

        // --- Status Section ---
        new Setting(containerEl).setName("Status").setHeading();

        const syncedUpTo = Date.parse(this.plugin.settings.cursor.split("|")[0]);
        const lastSync = Number.isNaN(syncedUpTo)
            ? "Never"
            : `Notes changed up to ${new Date(syncedUpTo).toLocaleString()}`;

        new Setting(containerEl)
            .setName("Last sync")
            .setDesc(lastSync)
            .addButton((button: ButtonComponent) =>
                button
                    .setButtonText("Sync now")
                    .setDisabled(!isConnected)
                    .onClick(async () => {
                        button.setButtonText("Syncing...");
                        button.setDisabled(true);
                        try {
                            await this.plugin.syncService.syncNotes();
                            this.display();
                        } catch (e: unknown) {
                            console.log("[Satset Sync] Sync failed:", e);
                            button.setButtonText("Failed");
                        } finally {
                            button.setDisabled(false);
                            setTimeout(() => button.setButtonText("Sync now"), 2000);
                        }
                    })
            );
    }
}
