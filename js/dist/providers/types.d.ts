import type { E2eeCodec } from "../e2ee.ts";
import type { RawReport } from "../enclave.ts";
export interface Evidence {
    /** The provider's own attested gateway, when it fronts models with one. */
    readonly gateway?: RawReport;
    readonly models: readonly RawReport[];
}
export interface E2eeWire {
    /** Which fields are sealed, and how (see e2ee.ts). */
    readonly codec: E2eeCodec;
    /** Request headers that tell the enclave which keys to use. */
    headers(clientPublicKey: string, modelPublicKey: string): Record<string, string>;
}
export interface Provider {
    /** Stable id used in pins, receipts and errors: "near", "venice". */
    readonly id: string;
    /** OpenAI-compatible base URL, e.g. https://cloud-api.near.ai/v1, or a same-origin proxy of it. */
    readonly baseUrl: string;
    /** Headers every call needs (authorization). Empty when a proxy adds them. */
    readonly headers: Record<string, string>;
    /**
     * How a prompt is protected on the way:
     *   e2ee                sealed to the model enclave's attested key; nothing in between can read it
     *   tls-pinned-gateway  sent over TLS pinned to the key the provider's gateway enclave attested (Node only)
     */
    readonly wires: ReadonlyArray<"e2ee" | "tls-pinned-gateway">;
    /** Host whose TLS key a gateway quote binds (tls-pinned-gateway). */
    readonly gatewayTlsHost?: string;
    readonly e2ee?: E2eeWire;
    fetchEvidence(model: string, nonce: string, fetch: typeof globalThis.fetch): Promise<Evidence>;
    /** Where the enclave's signature for a finished response is. */
    signatureUrl(model: string, responseId: string): string;
    /**
     * The text an enclave must have signed for one exchange. `exact` binds our bytes;
     * `suffix` is used where the layout is undocumented.
     */
    signedText(input: {
        model: string;
        role: "model" | "gateway";
        requestHash: string;
        responseHash: string;
    }): {
        exact?: string;
        suffix?: string;
    };
    /**
     * True when the provider forwards the request and response bytes unchanged, so the
     * signed hashes can equal the hashes of what we sent and received. A relay that
     * re-serializes can at best show which enclave signed (`signer` binding).
     */
    readonly bytesPreserved: boolean;
    /** Extra headers for an inference call on a given wire. */
    requestHeaders?(wire: "e2ee" | "tls-pinned-gateway"): Record<string, string>;
}
export interface ProviderOptions {
    apiKey?: string;
    baseUrl?: string;
}
export declare const bearer: (apiKey: string | undefined) => Record<string, string>;
export declare function getJson(provider: string, url: string, headers: Record<string, string>, doFetch: typeof fetch): Promise<unknown>;
/** One enclave's report. Only the outer shape is checked here; a malformed report fails its own checks (SPEC §3) without aborting its siblings. */
export declare function asReport(provider: string, value: unknown): RawReport;
