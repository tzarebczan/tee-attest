export type ErrorCode = "evidence_unavailable" | "evidence_malformed" | "verifier_unavailable" | "attestation_rejected" | "measurements_changed" | "signature_unavailable" | "signature_mismatch" | "e2ee_failed" | "reply_unsealed" | "transport_stopped" | "unsupported_request" | "network_error";
export declare class TeeError extends Error {
    readonly code: ErrorCode;
    readonly retryable: boolean;
    constructor(code: ErrorCode, message: string, options?: {
        retryable?: boolean;
        cause?: unknown;
    });
}
export declare class AttestationRejected extends TeeError {
    readonly failures: readonly string[];
    readonly report: string;
    constructor(provider: string, model: string, failures: readonly string[], report: string, code?: ErrorCode);
}
/** True for a TeeError (or a look-alike crossing a realm), and, when `code` is given, only with that code. Looks through `cause` chains (an SDK may wrap the error). */
export declare const isTeeError: (error: unknown, code?: ErrorCode) => error is TeeError;
/** The first TeeError in `error` or its `cause` chain (with `code`, if given). */
export declare function teeErrorOf(error: unknown, code?: ErrorCode): TeeError | undefined;
