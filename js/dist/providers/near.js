// NEAR AI Cloud: an attested gateway (its quote binds its TLS key) in front of
// attested model enclaves (Intel TDX + NVIDIA GPU, dstack). Model enclaves
// accept secp256k1 E2EE and sign sha256(request):sha256(response).
import { nearaiV3 } from "../e2ee.js";
import { TeeError } from "../errors.js";
import { asReport, bearer, getJson } from "./types.js";
export const NEAR_BASE_URL = "https://cloud-api.near.ai/v1";
export function near(options = {}) {
    const base = (options.baseUrl ?? NEAR_BASE_URL).replace(/\/$/, "");
    const headers = bearer(options.apiKey);
    const report = async (model, nonce, tls, doFetch) => {
        const query = new URLSearchParams({ model, nonce, signing_algo: "ecdsa", include_tls_fingerprint: String(tls) });
        return (await getJson("near", `${base}/attestation/report?${query}`, { ...headers, "x-no-aliasing": "true" }, doFetch));
    };
    return {
        id: "near",
        baseUrl: base,
        headers,
        wires: ["e2ee", "tls-pinned-gateway"],
        // Only the real host over https has a TLS key the gateway quote binds.
        gatewayTlsHost: new URL(base).protocol === "https:" && new URL(base).hostname === "cloud-api.near.ai" ? "cloud-api.near.ai" : undefined,
        e2ee: {
            codec: nearaiV3,
            headers: (client, model) => ({
                "x-signing-algo": "ecdsa",
                "x-client-pub-key": client,
                "x-model-pub-key": model.replace(/^04/, ""),
                "x-encryption-version": "3",
                "x-encrypt-all-fields": "true",
            }),
        },
        async fetchEvidence(model, nonce, doFetch) {
            // The gateway is asked for its TLS binding; model enclaves, which sit behind it, for the plain signer binding.
            const [bound, plain] = await Promise.all([report(model, nonce, true, doFetch), report(model, nonce, false, doFetch)]);
            // NEAR always fronts models with its gateway: a response without it is not accepted (SPEC §3).
            if (bound.gateway_attestation == null)
                throw new TeeError("evidence_malformed", "near: the response has no gateway attestation");
            if (!Array.isArray(plain.model_attestations) || plain.model_attestations.length === 0)
                throw new TeeError("evidence_malformed", "near: the response has no model attestations");
            return { gateway: asReport("near", bound.gateway_attestation), models: plain.model_attestations.map((r) => asReport("near", r)) };
        },
        signatureUrl: (model, id) => `${base}/signature/${encodeURIComponent(id)}?${new URLSearchParams({ model, signing_algo: "ecdsa" })}`,
        // The model enclave prefixes the model id; the gateway signs the two hashes alone.
        signedText: ({ model, role, requestHash, responseHash }) => ({
            exact: role === "gateway" ? `${requestHash}:${responseHash}` : `${model}:${requestHash}:${responseHash}`,
        }),
        bytesPreserved: true,
        requestHeaders: () => ({ "x-no-aliasing": "true" }),
    };
}
//# sourceMappingURL=near.js.map