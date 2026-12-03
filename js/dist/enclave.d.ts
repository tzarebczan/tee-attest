import type { Verifiers } from "./verifiers.ts";
/** One dstack enclave's evidence, as NEAR AI Cloud, Venice and other dstack providers return it. */
export interface RawReport {
    signing_address: string;
    signing_algo?: string;
    signing_public_key?: string;
    signing_key?: string;
    request_nonce?: string;
    nonce?: string;
    intel_quote: string;
    nvidia_payload?: string | null;
    event_log?: unknown;
    tls_cert_fingerprint?: string;
    info?: {
        app_id?: string;
        compose_hash?: string;
        os_image_hash?: string;
        tcb_info?: unknown;
    };
    [extra: string]: unknown;
}
export type Role = "model" | "gateway";
export type CheckName = "quote" | "tcb" | "no-debug" | "nonce" | "signer-binding" | "key-binding" | "tls-observed" | "rtmr3" | "compose" | "gpu" | "measurements";
export interface Check {
    readonly name: CheckName;
    readonly ok: boolean;
    /** A failed check the policy marked optional: reported, not fatal. */
    readonly optional?: boolean;
    readonly detail: string;
}
export interface Measurements {
    readonly mrTd: string;
    readonly composeHash: string;
    readonly osImageHash: string;
    readonly appId: string;
}
export interface VerifiedEnclave {
    readonly role: Role;
    readonly signingAddress: string;
    /** Uncompressed secp256k1 key (04‖x‖y hex): the encryption target. Null when the enclave does not publish one. */
    readonly signingPublicKey: string | null;
    /** Gateway only: SHA-256 of the TLS SPKI found bound in the quote. */
    readonly tlsSpkiSha256?: string;
    readonly tcbStatus: string;
    readonly advisoryIds: readonly string[];
    readonly measurements: Measurements;
    readonly checks: readonly Check[];
    readonly ok: boolean;
}
export interface Policy {
    /** Intel TCB statuses accepted. Default `["UpToDate"]`. */
    readonly allowedTcbStatuses: readonly string[];
    /** Require NVIDIA GPU evidence on model enclaves. Default true. */
    readonly requireGpu: boolean;
    /** Checks that may fail without rejecting the enclave (reported either way). Default none. */
    readonly optionalChecks: readonly CheckName[];
}
export declare const DEFAULT_POLICY: Policy;
/** The only checks a policy may mark optional (SPEC §5). The rest are the trust anchors. */
export declare const OPTIONAL_ALLOWED: readonly CheckName[];
/** Refuse a policy that would let a trust anchor fail. */
export declare function validatePolicy(policy: Policy): Policy;
export interface EnclaveContext {
    readonly role: Role;
    readonly nonce: string;
    /** Gateway with TLS binding: the host whose TLS key the quote binds. */
    readonly tlsHost?: string;
}
/** Run every check. Never throws for a bad enclave (it returns the failed checks); throws only `verifier_unavailable`. */
export declare function verifyEnclave(raw: RawReport, context: EnclaveContext, verifiers: Verifiers, policy?: Policy): Promise<VerifiedEnclave>;
