import { type Policy, type VerifiedEnclave } from "./enclave.ts";
import { type MeasurementPolicy } from "./pins.ts";
import type { Provider } from "./providers/types.ts";
import { type Verifiers } from "./verifiers.ts";
export interface Attestation {
    readonly provider: string;
    readonly model: string;
    readonly nonce: string;
    readonly verifiedAt: string;
    readonly gateway?: VerifiedEnclave;
    readonly models: readonly VerifiedEnclave[];
    /** Enclaves that passed. Only these are encrypted to or accepted as signers. */
    readonly trusted: readonly VerifiedEnclave[];
}
export type Receipt = {
    kind: "attestation";
    at: string;
    ok: boolean;
    provider: string;
    model: string;
    nonce: string;
    failures: readonly string[];
    report: string;
} | {
    kind: "reply";
    at: string;
    ok: boolean;
    provider: string;
    model: string;
    responseId?: string;
    binding: "exact" | "signer" | "none";
    signer?: string;
    requestHash?: string;
    responseHash?: string;
    detail: string;
};
export interface AttestorOptions {
    verifiers?: Verifiers;
    policy?: Partial<Policy>;
    measurements?: MeasurementPolicy;
    /** `fetch` used for evidence. Defaults to the global one. */
    fetch?: typeof globalThis.fetch;
    onReceipt?: (receipt: Receipt) => void;
    /** Ask the TLS-binding question for gateways (needs `verifiers.tlsSpki`, i.e. Node). Default: when tlsSpki exists. */
    observeGatewayTls?: boolean;
}
export declare function formatAttestation(a: Pick<Attestation, "provider" | "model" | "nonce" | "gateway" | "models">, ok: boolean): string;
export declare class Attestor {
    #private;
    readonly verifiers: Verifiers;
    readonly policy: Policy;
    constructor(options?: AttestorOptions);
    receipt(receipt: Receipt): void;
    /** Verify now, with a fresh nonce. Resolves only when the gateway (if any) and at least one model enclave pass. Every attempt emits one receipt. */
    attest(provider: Provider, model: string, { signal }?: {
        signal?: AbortSignal;
    }): Promise<Attestation>;
    /** As `attest`, reusing a passing result younger than `ttlMs` (0: never reuse). Concurrent callers share one check. Rejections are never cached. */
    attestCached(provider: Provider, model: string, ttlMs: number): Promise<Attestation>;
    /** Forget cached results (e.g. after a reply failed its signature check). A check already running is not reused afterwards. */
    invalidate(provider?: Provider, model?: string): void;
}
