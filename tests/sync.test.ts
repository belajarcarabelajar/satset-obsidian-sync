import { beforeEach, describe, expect, mock, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";

// obsidian ships types only, so the runtime values the plugin imports are stood in here.
const notices: string[] = [];

class TAbstractFile {
    path = "";
    name = "";
    parent: TFolder | null = null;
}
class TFolder extends TAbstractFile {
    children: TAbstractFile[] = [];
}
class TFile extends TAbstractFile {
    basename = "";
    extension = "";
}

mock.module("obsidian", () => ({
    Notice: class {
        constructor(message: string) {
            notices.push(message);
        }
        setMessage(): void {}
        hide(): void {}
    },
    TAbstractFile,
    TFile,
    TFolder,
    normalizePath: (p: string) => p.replace(/\\/g, "/").replace(/\/+/g, "/").replace(/^\/|\/$/g, ""),
    requestUrl: () => {
        throw new Error("network disabled in tests");
    },
    Plugin: class {},
    PluginSettingTab: class {},
    Setting: class {},
}));

const { SyncService } = await import("../src/sync");
const { migrateSettings } = await import("../src/settings");

const vector = JSON.parse(readFileSync(join(import.meta.dir, "fixtures", "sync-vector.json"), "utf8")) as {
    passphrase: string;
    wrongPassphrase: string;
    user_key: Record<string, unknown>;
    notes: { id: string; title: string; content: string; plain_title: string; plain_content: string }[];
};
const [V0, V1, V2] = vector.notes;

const SERVER = "https://satset.example.test";
const T1 = "2026-12-01T10:00:00.000Z";
const T2 = "2026-12-01T10:00:01.000Z";
const T3 = "2026-12-01T10:00:02.000Z";
const T4 = "2026-12-02T09:00:00.000Z";

function splitPath(path: string): { dir: string; name: string } {
    const slash = path.lastIndexOf("/");
    return slash === -1 ? { dir: "", name: path } : { dir: path.slice(0, slash), name: path.slice(slash + 1) };
}

class FakeVault {
    readonly root = new TFolder();
    readonly files = new Map<string, { file: TFile; content: string }>();
    readonly folders = new Map<string, TFolder>();

    private place(file: TFile, path: string): void {
        const { dir, name } = splitPath(path);
        const parent = dir === "" ? this.root : this.folders.get(dir);
        if (!parent) throw new Error("parent folder missing: " + dir);
        file.path = path;
        file.name = name;
        file.parent = parent;
        const dot = name.lastIndexOf(".");
        file.basename = dot === -1 ? name : name.slice(0, dot);
        file.extension = dot === -1 ? "" : name.slice(dot + 1);
    }
    private entry(file: TFile): { file: TFile; content: string } {
        const found = this.files.get(file.path);
        if (!found) throw new Error("no such file: " + file.path);
        return found;
    }
    getAbstractFileByPath(path: string): TAbstractFile | null {
        return this.files.get(path)?.file ?? this.folders.get(path) ?? null;
    }
    getMarkdownFiles(): TFile[] {
        return [...this.files.values()].map((e) => e.file).filter((f) => f.extension === "md");
    }
    async cachedRead(file: TFile): Promise<string> {
        return this.entry(file).content;
    }
    async read(file: TFile): Promise<string> {
        return this.entry(file).content;
    }
    async modify(file: TFile, content: string): Promise<void> {
        this.entry(file).content = content;
    }
    async create(path: string, content: string): Promise<TFile> {
        if (this.getAbstractFileByPath(path)) throw new Error("File already exists.");
        const file = new TFile();
        this.place(file, path);
        this.files.set(path, { file, content });
        return file;
    }
    async rename(file: TFile, newPath: string): Promise<void> {
        if (this.getAbstractFileByPath(newPath)) throw new Error("Destination file already exists!");
        const e = this.entry(file);
        this.files.delete(file.path);
        this.place(file, newPath);
        this.files.set(newPath, e);
    }
    async createFolder(path: string): Promise<void> {
        const folder = new TFolder();
        folder.path = path;
        folder.name = splitPath(path).name;
        this.folders.set(path, folder);
    }
    text(path: string): string | undefined {
        return this.files.get(path)?.content;
    }
    paths(): string[] {
        return [...this.files.keys()].sort();
    }
}

interface Reply {
    status: number;
    body: unknown;
}
interface Call {
    url: string;
    method: string;
    auth: string | undefined;
}
interface Routes {
    key?: () => Reply;
    notes?: (after: string | null) => Reply;
    ids?: () => Reply;
}

const ok = (body: unknown): Reply => ({ status: 200, body });
const err = (status: number, code: string): Reply => ({ status, body: { error: code, code } });
const keyOk = (): Reply => ok({ email: "user@example.test", ...vector.user_key });

function note(v: { id: string; title: string; content: string }, updated_at: string, extra: Record<string, unknown> = {}) {
    return {
        id: v.id,
        title: v.title,
        content: v.content,
        labels: [] as string[],
        pinned: false,
        archived: false,
        encrypted: true,
        created_at: "2026-11-01T08:00:00.000Z",
        updated_at,
        timestamp: 0,
        ...extra,
    };
}

function makeEnv(routes: Routes, settingsOverride: Record<string, unknown> = {}) {
    const vault = new FakeVault();
    const trashed: string[] = [];
    const calls: Call[] = [];
    const sleeps: number[] = [];
    const settings = {
        serverUrl: SERVER,
        apiKey: "satset_rk_test",
        passphrase: vector.passphrase,
        email: "",
        syncFolder: "Satset",
        syncIntervalMinutes: 5,
        cursor: "",
        syncedFiles: {} as Record<string, string>,
        ...settingsOverride,
    };
    const host = {
        settings,
        saveSettings: async () => {},
        app: {
            vault,
            fileManager: {
                trashFile: async (file: TFile) => {
                    trashed.push(file.path);
                    vault.files.delete(file.path);
                },
            },
        },
    };
    const transport = async (req: { url: string; method: string; headers: Record<string, string> }) => {
        calls.push({ url: req.url, method: req.method, auth: req.headers.Authorization });
        const u = new URL(req.url);
        const route = u.pathname;
        if (route === "/api/sync/key" && routes.key) return routes.key();
        if (route === "/api/sync/notes" && routes.notes) return routes.notes(u.searchParams.get("after"));
        if (route === "/api/sync/ids" && routes.ids) return routes.ids();
        return err(404, "not_found");
    };
    const service = new SyncService(host as never, { transport, sleep: async (ms: number) => void sleeps.push(ms) });
    return { vault, trashed, calls, sleeps, settings, service };
}

const routeNames = (calls: Call[]) => calls.map((c) => new URL(c.url).pathname);

beforeEach(() => {
    notices.length = 0;
});

describe("first sync", () => {
    test("creates one file per note with the decrypted title, body and frontmatter", async () => {
        const env = makeEnv({
            key: keyOk,
            notes: () =>
                ok({
                    notes: [
                        note(V0, T1, { labels: ["kerja", "rahasia"], pinned: true, archived: true }),
                        note(V1, T2),
                        note(V2, T3),
                    ],
                    next: null,
                }),
            ids: () => ok({ ids: [V0.id, V1.id, V2.id] }),
        });
        await env.service.syncNotes();

        expect(env.vault.paths()).toEqual([
            "Satset/Catatan rahasia- 你好 ✓.md",
            "Satset/Daftar belanja mingguan.md",
            "Satset/Judul tanpa isi.md",
        ]);
        expect(env.vault.text("Satset/Catatan rahasia- 你好 ✓.md")).toBe(
            "---\n" +
                'satset_id: "00000000-0000-4000-8000-0000000000c1"\n' +
                'created_at: "2026-11-01T08:00:00.000Z"\n' +
                'updated_at: "2026-12-01T10:00:00.000Z"\n' +
                "tags:\n" +
                '  - "kerja"\n' +
                '  - "rahasia"\n' +
                "pinned: true\n" +
                "archived: true\n" +
                "---\n" +
                "Rapat jam 09.00 di ruang kecil, bawa laptop. Kopi ☕ dan teh, Ünïcödé.\n"
        );
        expect(env.vault.text("Satset/Judul tanpa isi.md")).toBe(
            "---\n" +
                'satset_id: "00000000-0000-4000-8000-0000000000c3"\n' +
                'created_at: "2026-11-01T08:00:00.000Z"\n' +
                'updated_at: "2026-12-01T10:00:02.000Z"\n' +
                "---\n\n"
        );
        expect(notices).toContain("Sync complete: 3 created");
    });

    test("calls key, notes and ids once each with the read key as a Bearer token", async () => {
        const env = makeEnv({
            key: keyOk,
            notes: () => ok({ notes: [note(V1, T1)], next: null }),
            ids: () => ok({ ids: [V1.id] }),
        });
        await env.service.syncNotes();

        expect(env.calls.map((c) => c.url)).toEqual([
            "https://satset.example.test/api/sync/key",
            "https://satset.example.test/api/sync/notes",
            "https://satset.example.test/api/sync/ids",
        ]);
        expect(env.calls.map((c) => c.auth)).toEqual([
            "Bearer satset_rk_test",
            "Bearer satset_rk_test",
            "Bearer satset_rk_test",
        ]);
        expect(env.calls.map((c) => c.method)).toEqual(["GET", "GET", "GET"]);
    });

    test("saves the cursor of the last note as updated_at|id", async () => {
        const env = makeEnv({
            key: keyOk,
            notes: () => ok({ notes: [note(V0, T1), note(V1, T2)], next: null }),
            ids: () => ok({ ids: [V0.id, V1.id] }),
        });
        await env.service.syncNotes();
        expect(env.settings.cursor).toBe("2026-12-01T10:00:01.000Z|00000000-0000-4000-8000-0000000000c2");
    });

    test("stores the account email from the key route", async () => {
        const env = makeEnv({ key: keyOk, notes: () => ok({ notes: [], next: null }), ids: () => ok({ ids: [] }) });
        await env.service.syncNotes();
        expect(env.settings.email).toBe("user@example.test");
    });
});

describe("paging", () => {
    test("follows next to a second page and saves the cursor of its last note", async () => {
        const firstNext = T1 + "|" + V0.id;
        const env = makeEnv({
            key: keyOk,
            notes: (after) => {
                if (after === null) return ok({ notes: [note(V0, T1)], next: firstNext });
                if (after === firstNext) return ok({ notes: [note(V1, T2)], next: null });
                return err(400, "bad_cursor");
            },
            ids: () => ok({ ids: [V0.id, V1.id] }),
        });
        await env.service.syncNotes();

        expect(env.vault.paths()).toEqual(["Satset/Catatan rahasia- 你好 ✓.md", "Satset/Daftar belanja mingguan.md"]);
        expect(env.calls.map((c) => c.url)[2]).toBe(
            "https://satset.example.test/api/sync/notes?after=2026-12-01T10%3A00%3A00.000Z%7C00000000-0000-4000-8000-0000000000c1"
        );
        expect(env.settings.cursor).toBe("2026-12-01T10:00:01.000Z|00000000-0000-4000-8000-0000000000c2");
    });
});

describe("second sync", () => {
    test("asks for notes after the saved cursor and updates the changed file in place", async () => {
        const cursor1 = T1 + "|" + V1.id;
        const env = makeEnv({
            key: keyOk,
            notes: (after) => {
                if (after === null) return ok({ notes: [note(V1, T1)], next: null });
                if (after === cursor1) return ok({ notes: [note(V1, T4, { content: V0.content })], next: null });
                return err(400, "bad_cursor");
            },
            ids: () => ok({ ids: [V1.id] }),
        });
        await env.service.syncNotes();
        await env.service.syncNotes();

        expect(env.vault.paths()).toEqual(["Satset/Daftar belanja mingguan.md"]);
        expect(env.vault.text("Satset/Daftar belanja mingguan.md")).toBe(
            "---\n" +
                'satset_id: "00000000-0000-4000-8000-0000000000c2"\n' +
                'created_at: "2026-11-01T08:00:00.000Z"\n' +
                'updated_at: "2026-12-02T09:00:00.000Z"\n' +
                "---\n" +
                "Rapat jam 09.00 di ruang kecil, bawa laptop. Kopi ☕ dan teh, Ünïcödé.\n"
        );
        expect(notices).toContain("Sync complete: 1 updated");
    });

    test("renames the file when the note title changed", async () => {
        const cursor1 = T1 + "|" + V1.id;
        const env = makeEnv({
            key: keyOk,
            notes: (after) => {
                if (after === null) return ok({ notes: [note(V1, T1)], next: null });
                return ok({ notes: [note(V1, T4, { title: V2.title })], next: null });
            },
            ids: () => ok({ ids: [V1.id] }),
        });
        await env.service.syncNotes();
        expect(env.settings.cursor).toBe(cursor1);
        await env.service.syncNotes();

        expect(env.vault.paths()).toEqual(["Satset/Judul tanpa isi.md"]);
        expect(env.vault.text("Satset/Judul tanpa isi.md")).toContain('satset_id: "00000000-0000-4000-8000-0000000000c2"');
        expect(notices).toContain("Sync complete: 1 renamed");
    });
});

describe("reconcile by id list", () => {
    function twoNotesThenOneId() {
        let run = 0;
        return makeEnv({
            key: keyOk,
            notes: (after) => (after === null ? ok({ notes: [note(V0, T1), note(V1, T2)], next: null }) : ok({ notes: [], next: null })),
            ids: () => (++run === 1 ? ok({ ids: [V0.id, V1.id] }) : ok({ ids: [V0.id] })),
        });
    }

    test("moves an unedited file whose id is gone to the trash", async () => {
        const env = twoNotesThenOneId();
        await env.service.syncNotes();
        await env.service.syncNotes();

        expect(env.trashed).toEqual(["Satset/Daftar belanja mingguan.md"]);
        expect(env.vault.paths()).toEqual(["Satset/Catatan rahasia- 你好 ✓.md"]);
    });

    test("keeps a locally edited file whose id is gone as a conflict copy", async () => {
        const env = twoNotesThenOneId();
        await env.service.syncNotes();
        const path = "Satset/Daftar belanja mingguan.md";
        const f = env.vault.getAbstractFileByPath(path) as TFile;
        await env.vault.modify(f, (env.vault.text(path) ?? "") + "my local edit\n");
        await env.service.syncNotes();

        expect(env.trashed).toEqual([]);
        expect(env.vault.text(path)).toBeUndefined();
        const conflict = env.vault.paths().find((p) => p.startsWith("Satset/Daftar belanja mingguan (Conflict "));
        expect(conflict).toBeDefined();
        const text = env.vault.text(conflict as string) ?? "";
        expect(text).toContain('satset_conflict_of: "00000000-0000-4000-8000-0000000000c2"');
        expect(text).not.toContain("satset_id:");
        expect(text).toContain("my local edit");
    });

    test("deletes nothing and warns when the server lists no ids while synced files exist", async () => {
        let run = 0;
        const env = makeEnv({
            key: keyOk,
            notes: (after) => (after === null ? ok({ notes: [note(V0, T1), note(V1, T2)], next: null }) : ok({ notes: [], next: null })),
            ids: () => (++run === 1 ? ok({ ids: [V0.id, V1.id] }) : ok({ ids: [] })),
        });
        await env.service.syncNotes();
        await env.service.syncNotes();

        expect(env.trashed).toEqual([]);
        expect(env.vault.paths().length).toBe(2);
        expect(notices.some((n) => n.includes("listed no notes"))).toBe(true);
    });

    test("deletes nothing when the ids call fails", async () => {
        let run = 0;
        const env = makeEnv({
            key: keyOk,
            notes: () => ok({ notes: run === 0 ? [note(V0, T1)] : [], next: null }),
            ids: () => (run++ === 0 ? ok({ ids: [V0.id] }) : err(500, "internal")),
        });
        await env.service.syncNotes();
        await env.service.syncNotes();

        expect(env.trashed).toEqual([]);
        expect(env.vault.paths()).toEqual(["Satset/Catatan rahasia- 你好 ✓.md"]);
    });
});

describe("held notes", () => {
    test("does not write a non-v3 note and keeps the cursor before it", async () => {
        const env = makeEnv({
            key: keyOk,
            notes: () =>
                ok({
                    notes: [
                        note(V0, T1),
                        note({ id: "plain-0001", title: "Plain old title", content: "plain body" }, T2, { encrypted: false }),
                        note(V1, T3),
                    ],
                    next: null,
                }),
            ids: () => ok({ ids: [V0.id, "plain-0001", V1.id] }),
        });
        await env.service.syncNotes();

        expect(env.vault.paths()).toEqual(["Satset/Catatan rahasia- 你好 ✓.md", "Satset/Daftar belanja mingguan.md"]);
        expect(env.settings.cursor).toBe("2026-12-01T10:00:00.000Z|00000000-0000-4000-8000-0000000000c1");
        expect(notices.some((n) => n.includes("finish the encryption migration in the Satset web app"))).toBe(true);
    });
});

describe("wrong passphrase", () => {
    test("writes nothing, fetches no notes and keeps the cursor", async () => {
        const env = makeEnv(
            { key: keyOk, notes: () => ok({ notes: [note(V0, T1)], next: null }), ids: () => ok({ ids: [V0.id] }) },
            { passphrase: vector.wrongPassphrase, cursor: "2026-11-30T00:00:00.000Z|x" }
        );
        await env.service.syncNotes();

        expect(env.vault.paths()).toEqual([]);
        expect(env.vault.folders.size).toBe(0);
        expect(routeNames(env.calls)).toEqual(["/api/sync/key"]);
        expect(env.settings.cursor).toBe("2026-11-30T00:00:00.000Z|x");
        expect(notices.some((n) => /wrong encryption passphrase/i.test(n))).toBe(true);
    });
});

describe("rate limit", () => {
    test("keeps the first page, saves its cursor and stops before ids", async () => {
        const firstNext = T1 + "|" + V0.id;
        const env = makeEnv({
            key: keyOk,
            notes: (after) => (after === null ? ok({ notes: [note(V0, T1)], next: firstNext }) : err(429, "rate_limited")),
            ids: () => ok({ ids: [] }),
        });
        await env.service.syncNotes();

        expect(env.vault.paths()).toEqual(["Satset/Catatan rahasia- 你好 ✓.md"]);
        expect(env.settings.cursor).toBe("2026-12-01T10:00:00.000Z|00000000-0000-4000-8000-0000000000c1");
        expect(routeNames(env.calls)).toEqual(["/api/sync/key", "/api/sync/notes", "/api/sync/notes"]);
        expect(notices.some((n) => n.includes("rate limited, continuing next sync"))).toBe(true);
    });
});

describe("error messages", () => {
    const cases: [string, Reply, string][] = [
        ["plan_required", err(403, "plan_required"), "Obsidian sync needs a Pro or Team plan"],
        ["scope_forbidden", err(403, "scope_forbidden"), "this key cannot read notes: create a read key in Satset Integrations"],
        ["key_revoked", err(401, "key_revoked"), "read key invalid, revoked or expired"],
        ["no_user_key", err(404, "no_user_key"), "set an encryption passphrase in the Satset web app"],
    ];
    for (const [code, reply, message] of cases) {
        test(code + " shows its own notice and writes nothing", async () => {
            const env = makeEnv({ key: () => reply, notes: () => ok({ notes: [note(V0, T1)], next: null }) });
            await env.service.syncNotes();

            expect(env.vault.paths()).toEqual([]);
            expect(routeNames(env.calls)).toEqual(["/api/sync/key"]);
            expect(notices.some((n) => n.includes(message))).toBe(true);
        });
    }

    test("retries a 5xx answer with backoff and then syncs", async () => {
        let keyCalls = 0;
        const env = makeEnv({
            key: () => (++keyCalls === 1 ? err(503, "internal") : keyOk()),
            notes: () => ok({ notes: [note(V1, T1)], next: null }),
            ids: () => ok({ ids: [V1.id] }),
        });
        await env.service.syncNotes();

        expect(env.sleeps.length).toBe(1);
        expect(env.vault.paths()).toEqual(["Satset/Daftar belanja mingguan.md"]);
    });

    test("refuses a plain http server URL before any request", async () => {
        const env = makeEnv({ key: keyOk }, { serverUrl: "http://satset.example.test" });
        await env.service.syncNotes();

        expect(env.calls).toEqual([]);
        expect(notices.some((n) => n.includes("Server URL must use https."))).toBe(true);
    });
});

describe("connect and disconnect", () => {
    test("connect verifies the passphrase and reports the account", async () => {
        const env = makeEnv({ key: keyOk });
        expect(await env.service.connect()).toBe(true);
        expect(env.settings.email).toBe("user@example.test");
        expect(notices).toContain("Connected as user@example.test");
    });

    test("connect fails on a wrong passphrase and stores no email", async () => {
        const env = makeEnv({ key: keyOk }, { passphrase: vector.wrongPassphrase });
        expect(await env.service.connect()).toBe(false);
        expect(env.settings.email).toBe("");
        expect(notices.some((n) => /wrong encryption passphrase/i.test(n))).toBe(true);
    });

    test("disconnect clears the key, passphrase, email, cursor and hashes", async () => {
        const env = makeEnv({}, { email: "user@example.test", cursor: T1 + "|x", syncedFiles: { x: "h" } });
        await env.service.disconnect();
        expect(env.settings).toEqual({
            serverUrl: SERVER,
            apiKey: "",
            passphrase: "",
            email: "",
            syncFolder: "Satset",
            syncIntervalMinutes: 5,
            cursor: "",
            syncedFiles: {},
        });
    });
});

describe("settings migration", () => {
    // The 1.x server URL field name is assembled so the repository holds no text of the retired provider.
    const OLD_URL_FIELD = "supa" + "baseUrl";

    test("drops the old server fields and key, keeps folder, interval and hashes", () => {
        const migrated = migrateSettings({
            [OLD_URL_FIELD]: "https://old.example.test",
            userId: "u-1",
            lastSyncTime: "2026-01-01T00:00:00Z",
            apiKey: "old_key",
            email: "old@example.test",
            syncFolder: "Notes",
            syncIntervalMinutes: 10,
            syncedFiles: { a: "h1" },
        });
        expect(migrated).toEqual({
            serverUrl: "https://satset.belajarcarabelajar.com",
            apiKey: "",
            passphrase: "",
            email: "",
            syncFolder: "Notes",
            syncIntervalMinutes: 10,
            cursor: "",
            syncedFiles: { a: "h1" },
        });
    });

    test("keeps current settings as they are", () => {
        const current = {
            serverUrl: "https://self.example.test",
            apiKey: "k",
            passphrase: "p",
            email: "e@example.test",
            syncFolder: "S",
            syncIntervalMinutes: 0,
            cursor: T1 + "|x",
            syncedFiles: { b: "h2" },
        };
        expect(migrateSettings(current)).toEqual(current);
    });

    test("fills defaults for an empty data.json", () => {
        expect(migrateSettings(null)).toEqual({
            serverUrl: "https://satset.belajarcarabelajar.com",
            apiKey: "",
            passphrase: "",
            email: "",
            syncFolder: "Satset",
            syncIntervalMinutes: 5,
            cursor: "",
            syncedFiles: {},
        });
    });
});
