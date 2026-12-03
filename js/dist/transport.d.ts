import type { Attestation, Attestor } from "./attestor.ts";
import type { Provider } from "./providers/types.ts";
export type Binding = "exact" | "signer" | "none";
export type Wire = "e2ee" | "tls-pinned-gateway";
export interface AttestedFetchOptions {
    attestor: Attestor;
    provider: Provider;
    /** Default: e2ee when the provider offers it, else tls-pinned-gateway. */
    wire?: Wire;
    /** "per-call": a fresh attestation before every request. Default `{ ttlMs: 600_000 }`. */
    attest?: "per-call" | {
        ttlMs: number;
    };
    /** Default "await": no reply is handed over before its signature is checked. */
    signatures?: "await" | "background" | "off";
    /** The weakest binding accepted. Default "exact". "signer" does not tie a reply to the enclave: never execute tools on it. */
    require?: Exclude<Binding, "none">;
    /** Background mode only: what a failed check does. "stop" latches this fetch shut. Default "stop". */
    onUnverified?: "stop" | "warn";
    /** e2ee: move tool definitions/calls/results into sealed text (default true). False refuses requests carrying tools. */
    sealTools?: boolean;
    /** The fetch used for inference. tls-pinned-gateway needs one bound to the attested key: see `pinnedFetch` in /node. */
    fetch?: typeof globalThis.fetch;
    /** tls-pinned-gateway: make a fetch that only completes TLS with this SPKI sha256. */
    pinnedFetch?: (spkiSha256: string) => typeof globalThis.fetch;
    /** Waits between signature polls, in ms. Default 0.5, 1, 2, 3, 5, 8, 13 s (32.5 s in all). */
    signatureWaits?: readonly number[];
    /** Background mode: how long reading a handed-over reply may take before its check ends as "incomplete". Default 120 000. */
    backgroundDeadlineMs?: number;
}
export interface ReplyProof {
    readonly responseId: string | null;
    readonly binding: Binding;
    readonly signer?: string;
    readonly requestHash: string;
    readonly responseHash: string;
    readonly detail: string;
}
export interface Stats {
    exact: number;
    signer: number;
    none: number;
}
export type AttestedFetch = typeof globalThis.fetch & {
    /** Wait for background checks; returns the totals. */
    settle(): Promise<Stats>;
    readonly stats: Readonly<Stats>;
    /** The proof for the most recent reply whose check finished. */
    readonly last: ReplyProof | undefined;
    /** The attestation the most recent request was sent under. */
    readonly attestation: Attestation | undefined;
};
/** Re-read a reply stream through `open`, event by event, and write each event out in canonical form. */
export declare function openSse(open: (value: unknown, final: boolean) => unknown): TransformStream<Uint8Array, Uint8Array>;
/** Fold an SSE chat-completion stream into the one JSON object a non-streaming caller expects (SPEC §10): `delta` and `message` events, every opened field kept. */
export declare function aggregateSse(sse: string): Record<string, unknown>;
/** Fetch the enclave signature for one exchange and judge it. Never throws. */
export declare function checkReplySignature(input: {
    provider: Provider;
    model: string;
    attestation: Attestation;
    responseId: string;
    requestHash: string;
    responseHash: string;
    fetch: typeof globalThis.fetch;
    waits?: readonly number[];
    signal?: AbortSignal;
}): Promise<ReplyProof>;
export declare function createAttestedFetch(options: AttestedFetchOptions): AttestedFetch;
