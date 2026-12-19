import { beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
    NotV3Error,
    UnsupportedKdfError,
    WrongPassphraseError,
    decryptField,
    isV3,
    unwrapDek,
} from "../src/crypto";

// Hard-coded from satset server/test/fixtures/sync-vector.json so drift between the repos fails here.
const FIXTURE_SHA256 = "b5babaa6cebdc34acb3740800d2d0b26754a4ffb2f960d85f1010943688b0aba";

const fixtureBytes = readFileSync(join(import.meta.dir, "fixtures", "sync-vector.json"));
const vector = JSON.parse(fixtureBytes.toString("utf8")) as {
    passphrase: string;
    wrongPassphrase: string;
    user_key: {
        wrapped_dek_pass: string;
        pass_salt: string;
        kdf: string;
        kdf_iterations: number;
        key_id: string;
    };
    notes: { id: string; title: string; content: string; plain_title: string; plain_content: string }[];
};

const toHex = (buf: ArrayBuffer): string =>
    Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");

describe("sync vector fixture", () => {
    test("matches the satset golden vector byte for byte", async () => {
        const digest = await crypto.subtle.digest("SHA-256", fixtureBytes);
        expect(toHex(digest)).toBe(FIXTURE_SHA256);
    });
});

describe("unwrapDek", () => {
    test("rejects a wrong passphrase with WrongPassphraseError", async () => {
        await expect(unwrapDek(vector.user_key, vector.wrongPassphrase)).rejects.toBeInstanceOf(WrongPassphraseError);
    });

    test("rejects an unknown kdf with UnsupportedKdfError", async () => {
        const userKey = { ...vector.user_key, kdf: "argon2id" };
        await expect(unwrapDek(userKey, vector.passphrase)).rejects.toBeInstanceOf(UnsupportedKdfError);
    });

    test("rejects non-positive iterations with UnsupportedKdfError", async () => {
        const userKey = { ...vector.user_key, kdf_iterations: 0 };
        await expect(unwrapDek(userKey, vector.passphrase)).rejects.toBeInstanceOf(UnsupportedKdfError);
    });
});

describe("decryptField with the right passphrase", () => {
    let dek: CryptoKey;
    beforeAll(async () => {
        dek = await unwrapDek(vector.user_key, vector.passphrase);
    });

    for (const [i, note] of vector.notes.entries()) {
        test(`decrypts note ${i + 1} title`, async () => {
            expect(await decryptField(note.title, dek)).toBe(note.plain_title);
        });
        test(`decrypts note ${i + 1} content`, async () => {
            expect(await decryptField(note.content, dek)).toBe(note.plain_content);
        });
    }

    test("passes empty, null and undefined through as an empty string", async () => {
        expect(await decryptField("", dek)).toBe("");
        expect(await decryptField(null, dek)).toBe("");
        expect(await decryptField(undefined, dek)).toBe("");
    });

    test("rejects a plain non-v3 string with NotV3Error", async () => {
        await expect(decryptField("plain text note", dek)).rejects.toBeInstanceOf(NotV3Error);
    });

    test("rejects a tampered v3 ciphertext with decrypt_failed", async () => {
        const parts = vector.notes[0].title.split("|");
        const ct = parts[3];
        parts[3] = (ct[0] === "A" ? "B" : "A") + ct.slice(1);
        await expect(decryptField(parts.join("|"), dek)).rejects.toThrow("decrypt_failed");
    });
});

describe("isV3", () => {
    test("accepts a v3 blob and rejects other values", () => {
        expect(isV3(vector.notes[0].title)).toBe(true);
        expect(isV3("plain")).toBe(false);
        expect(isV3("")).toBe(false);
        expect(isV3(null)).toBe(false);
        expect(isV3(42)).toBe(false);
    });
});
