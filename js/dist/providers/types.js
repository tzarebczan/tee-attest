// A provider adapter says where evidence comes from and how this provider's
// wire works. The checks, pinning, caching, sealing and signature logic are
// shared. Add a provider by writing one of these (see providers/near.ts).
import { TeeError } from "../errors.js";
export const bearer = (apiKey) => (apiKey ? { authorization: `Bearer ${apiKey}` } : {});
const RETRYABLE = new Set([408, 425, 429, 500, 502, 503, 504]);
export async function getJson(provider, url, headers, doFetch) {
    let response;
    try {
        response = await doFetch(url, { headers: { accept: "application/json", ...headers }, redirect: "error" });
    }
    catch (cause) {
        throw new TeeError("evidence_unavailable", `${provider}: network error: ${String(cause)}`, { retryable: true, cause });
    }
    const text = await response.text();
    if (!response.ok)
        throw new TeeError("evidence_unavailable", `${provider}: HTTP ${response.status}: ${text.slice(0, 200)}`, { retryable: RETRYABLE.has(response.status) });
    try {
        return JSON.parse(text);
    }
    catch {
        throw new TeeError("evidence_malformed", `${provider}: evidence is not JSON`);
    }
}
/** One enclave's report. Only the outer shape is checked here; a malformed report fails its own checks (SPEC §3) without aborting its siblings. */
export function asReport(provider, value) {
    if (typeof value !== "object" || value === null || Array.isArray(value))
        throw new TeeError("evidence_malformed", `${provider}: an enclave report is not an object`);
    return value;
}
//# sourceMappingURL=types.js.map