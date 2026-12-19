/**
 * Client side of satset end-to-end encryption, matching apps/web/src/lib/e2ee/keys.ts in satset.
 * WebCrypto only: Obsidian mobile has no Node crypto.
 */

export interface UserKey {
    wrapped_dek_pass: string;
    pass_salt: string;
    kdf: string;
    kdf_iterations: number;
    key_id: string;
}

const SUPPORTED_KDF = "PBKDF2-SHA256";
const IV_LENGTH = 12;
const V3_PREFIX = "v3|";

export class WrongPassphraseError extends Error {
    constructor() {
        super("Wrong passphrase");
        this.name = "WrongPassphraseError";
    }
}

export class UnsupportedKdfError extends Error {
    constructor(detail: string) {
        super("Unsupported key derivation: " + detail);
        this.name = "UnsupportedKdfError";
    }
}

export class NotV3Error extends Error {
    constructor() {
        super("Field is not a v3 blob");
        this.name = "NotV3Error";
    }
}

const base64ToBytes = (base64: string): Uint8Array => {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
};

const parseWrapped = (wrapped: string): { iv: Uint8Array; ct: Uint8Array } => {
    const parts = wrapped.split(".");
    if (parts.length !== 2 || !parts[0] || !parts[1]) {
        throw new Error("invalid_wrapped_key");
    }
    const iv = base64ToBytes(parts[0]);
    const ct = base64ToBytes(parts[1]);
    if (iv.length !== IV_LENGTH) {
        throw new Error("invalid_wrapped_key");
    }
    return { iv, ct };
};

export async function unwrapDek(userKey: UserKey, passphrase: string): Promise<CryptoKey> {
    if (userKey.kdf !== SUPPORTED_KDF) {
        throw new UnsupportedKdfError(String(userKey.kdf));
    }
    const iterations = userKey.kdf_iterations;
    if (!Number.isInteger(iterations) || iterations <= 0) {
        throw new UnsupportedKdfError("iterations " + String(iterations));
    }
    const subtle = globalThis.crypto.subtle;
    const material = await subtle.importKey(
        "raw",
        new TextEncoder().encode(passphrase) as BufferSource,
        "PBKDF2",
        false,
        ["deriveKey"],
    );
    const kek = await subtle.deriveKey(
        { name: "PBKDF2", salt: base64ToBytes(userKey.pass_salt) as BufferSource, iterations, hash: "SHA-256" },
        material,
        { name: "AES-GCM", length: 256 },
        false,
        ["wrapKey", "unwrapKey"],
    );
    try {
        const { iv, ct } = parseWrapped(userKey.wrapped_dek_pass);
        return await subtle.unwrapKey(
            "raw",
            ct as BufferSource,
            kek,
            { name: "AES-GCM", iv: iv as BufferSource },
            { name: "AES-GCM" },
            false,
            ["decrypt"],
        );
    } catch {
        // AES-GCM cannot tell a wrong KEK from a corrupt blob, so both read as a wrong passphrase.
        throw new WrongPassphraseError();
    }
}

export function isV3(value: unknown): boolean {
    return typeof value === "string" && value.startsWith(V3_PREFIX) && value.split("|").length === 4;
}

export async function decryptField(value: string | null | undefined, dek: CryptoKey): Promise<string> {
    if (value === null || value === undefined || value === "") {
        return "";
    }
    if (!isV3(value)) {
        throw new NotV3Error();
    }
    const [, , ivB64, ctB64] = value.split("|");
    try {
        const plain = await globalThis.crypto.subtle.decrypt(
            { name: "AES-GCM", iv: base64ToBytes(ivB64) as BufferSource },
            dek,
            base64ToBytes(ctB64) as BufferSource,
        );
        return new TextDecoder().decode(plain);
    } catch {
        throw new Error("decrypt_failed");
    }
}
