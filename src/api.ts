/**
 * Satset Sync - HTTP client for the read-only sync API (GET /api/sync/key, /notes, /ids).
 *
 * Retry: 5xx and network failures are retried with exponential backoff; 4xx answers are not.
 */
import { requestUrl } from "obsidian";
import { PermanentError, checkServerUrl, isPermanentError } from "./util";

const MAX_RETRIES = 3;
const BASE_DELAY_MS = 1000; // 1s → 2s → 4s

export interface HttpRequest {
    url: string;
    method: "GET";
    headers: Record<string, string>;
}

/** body is undefined when the response is not JSON. */
export interface HttpResponse {
    status: number;
    body: unknown;
}

export type Transport = (request: HttpRequest) => Promise<HttpResponse>;

export const obsidianTransport: Transport = async (request) => {
    const response = await requestUrl({ ...request, throw: false });
    let body: unknown;
    try {
        body = response.json;
    } catch {
        // response.json parses lazily and throws on a non-JSON body.
        body = undefined;
    }
    return { status: response.status, body };
};

/** A 4xx answer from the sync API: never retried, its message tells the user what to do. */
export class ApiError extends PermanentError {
    constructor(message: string, readonly status: number, readonly code: string) {
        super(message);
        this.name = "ApiError";
    }
}

export function apiErrorMessage(status: number, code: string): string {
    if (status === 401) return "read key invalid, revoked or expired. Create a new read key in Satset Integrations.";
    if (code === "scope_forbidden") return "this key cannot read notes: create a read key in Satset Integrations.";
    if (code === "plan_required") return "Obsidian sync needs a Pro or Team plan.";
    if (code === "no_user_key") return "no encryption key yet: set an encryption passphrase in the Satset web app.";
    if (status === 429) return "Satset rate limited, continuing next sync.";
    return "HTTP " + status + ": " + (code || "request refused");
}

/**
 * GET {serverUrl}/api/sync/{path} with the read key as a Bearer token. 4xx answers become
 * ApiError; other failures are retried MAX_RETRIES times with backoff plus jitter.
 */
export async function apiGet(
    path: string,
    settings: { serverUrl: string; apiKey: string },
    transport: Transport,
    sleep: (ms: number) => Promise<void>,
): Promise<unknown> {
    const { serverUrl, apiKey } = settings;
    if (!serverUrl) throw new PermanentError("Server URL not configured.");
    if (!apiKey) throw new PermanentError("Read key not configured.");
    // Checked before any request so the read key never leaves over plain http.
    const urlError = checkServerUrl(serverUrl);
    if (urlError) throw new PermanentError(urlError);

    const url = serverUrl.replace(/\/+$/, "") + "/api/sync/" + path;
    let lastError: Error = new Error("Request failed");

    for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
        if (attempt > 0) {
            const jitter = Math.random() * 500;
            const delay = BASE_DELAY_MS * Math.pow(2, attempt - 1) + jitter;
            console.debug("[Satset Sync] Retry " + attempt + "/" + MAX_RETRIES + " in " + Math.round(delay) + "ms...");
            await sleep(delay);
        }

        try {
            const response = await transport({
                url,
                method: "GET",
                headers: { Accept: "application/json", Authorization: "Bearer " + apiKey },
            });

            if (response.status >= 200 && response.status < 300) {
                if (response.body === undefined) {
                    throw new PermanentError("Unexpected non-JSON response (HTTP " + response.status + ").");
                }
                return response.body;
            }

            if (response.status >= 400 && response.status < 500) {
                const body = response.body as { code?: unknown } | undefined;
                const code = typeof body?.code === "string" ? body.code : "";
                throw new ApiError(apiErrorMessage(response.status, code), response.status, code);
            }

            lastError = new Error(
                "Server error (HTTP " + response.status + "). " +
                (attempt < MAX_RETRIES ? "Retrying..." : "All retries exhausted.")
            );
        } catch (error: unknown) {
            const err = error instanceof Error ? error : new Error(String(error));
            if (isPermanentError(err)) throw err;
            // Network error or unexpected failure: retry
            lastError = err;
        }
    }

    throw new Error("Request failed after " + MAX_RETRIES + " retries: " + lastError.message);
}
