// Venice: a relay in front of dstack model enclaves (for its `e2ee-*` models).
// No gateway of its own to attest; prompts are sealed to the model enclave key.
import { dstackV1 } from "../e2ee.js";
import { asReport, bearer, getJson } from "./types.js";
export const VENICE_BASE_URL = "https://api.venice.ai/api/v1";
export function venice(options = {}) {
    const base = (options.baseUrl ?? VENICE_BASE_URL).replace(/\/$/, "");
    const headers = bearer(options.apiKey);
    return {
        id: "venice",
        baseUrl: base,
        headers,
        wires: ["e2ee"],
        e2ee: {
            codec: dstackV1,
            headers: (client, model) => ({
                "x-venice-tee-client-pub-key": client,
                "x-venice-tee-model-pub-key": model,
                "x-venice-tee-signing-algo": "ecdsa",
            }),
        },
        async fetchEvidence(model, nonce, doFetch) {
            const body = await getJson("venice", `${base}/tee/attestation?${new URLSearchParams({ model, nonce })}`, headers, doFetch);
            return { models: [asReport("venice", body)] };
        },
        signatureUrl: (model, id) => `${base}/tee/signature?${new URLSearchParams({ model, request_id: id })}`,
        // Undocumented layout: require that it ends with our two hashes.
        signedText: ({ requestHash, responseHash }) => ({ suffix: `${requestHash}:${responseHash}` }),
        bytesPreserved: false,
    };
}
//# sourceMappingURL=venice.js.map