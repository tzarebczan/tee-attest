import { toHex } from "./hex.ts";
export interface QuoteFacts {
    readonly tcbStatus: string;
    readonly advisoryIds: readonly string[];
    readonly debugEnabled: boolean;
    readonly reportData: Uint8Array;
    readonly mrTd: Uint8Array;
    readonly mrConfigId: Uint8Array;
    readonly rtMr3: Uint8Array;
}
export interface GpuVerdict {
    readonly pass: boolean;
    readonly detail: string;
}
export interface Verifiers {
    /** Verify an Intel TDX quote (hex). Throws `verifier_unavailable` only when collateral cannot be had; any other throw is a bad quote. */
    tdxQuote(quoteHex: string): Promise<QuoteFacts>;
    /** Verify NVIDIA GPU evidence (the provider's `nvidia_payload` text) against our nonce. */
    gpuEvidence(payload: string, nonce: string): Promise<GpuVerdict>;
    /** SHA-256 (hex) of the SubjectPublicKeyInfo the host presents over TLS. Absent in browsers. */
    tlsSpki?(host: string): Promise<string>;
}
/** Intel's own Provisioning Certification Service. Not a provider's mirror: the default trusts no inference provider for collateral. */
export declare const INTEL_PCS_URL = "https://api.trustedservices.intel.com";
export declare const NRAS_URL = "https://nras.attestation.nvidia.com/v3/attest/gpu";
export declare const NRAS_ISSUER = "https://nras.attestation.nvidia.com";
export declare const NRAS_JWKS_URL = "https://nras.attestation.nvidia.com/.well-known/jwks.json";
export interface DcapOptions {
    /** PCS/PCCS base URL. Default Intel's. Point a browser at a same-origin proxy of Intel's (no CORS there). */
    pccsUrl?: string;
    /** Collateral is reused this long per platform (by PCK chain). Default 1h; 0 disables. */
    collateralTtlMs?: number;
    /** Supply PCS collateral from a host fetcher. DCAP still verifies it under Intel's root. */
    getCollateral?: (quoteHex: string) => Promise<unknown>;
}
/** Intel DCAP quote verification with Phala's pure-JS `dcap-qvl` (runs in Node and browsers). */
export declare function dcapVerifier(options?: DcapOptions): Verifiers["tdxQuote"];
export interface NrasOptions {
    url?: string;
    /** Where the key set is fetched. Default NVIDIA's own (authenticated by TLS to NVIDIA). */
    jwksUrl?: string;
    /**
     * A key set fetched from anywhere but NVIDIA's own URL (a relay, for a page) is not
     * authenticated by TLS, so each key used must chain to one of these intermediates
     * (SPKI sha256). Default `NVIDIA_NRAS_INTERMEDIATES`.
     */
    pinnedIntermediates?: readonly string[];
    /** Key set reuse, ms. Default 10 minutes. */
    jwksTtlMs?: number;
    fetch?: typeof fetch;
}
/** SPKI sha256 of NVIDIA Attestation Service GPU Intermediate 004 (to 2029-12-08) and 005 (to 2030-10-08), read from NVIDIA's live JWKS on 2026-12-03. */
export declare const NVIDIA_NRAS_INTERMEDIATES: readonly string[];
/**
 * NVIDIA Remote Attestation Service (SPEC §4). The response shape is checked whole;
 * every token (overall and per GPU) must verify against NVIDIA's keys (ES384, NVIDIA's
 * issuer, an unexpired exp), chosen by kid; the overall result must be true and the
 * overall token must carry our nonce.
 */
export declare function nrasVerifier(options?: NrasOptions): Verifiers["gpuEvidence"];
/** Default verifiers: Intel DCAP and NVIDIA NRAS, both checked locally. Add `tlsSpki` from `@tzarebczan/tee-attest/node` on a server. */
export declare function defaultVerifiers(options?: {
    dcap?: DcapOptions;
    nras?: NrasOptions;
    tlsSpki?: Verifiers["tlsSpki"];
}): Verifiers;
export { toHex };
