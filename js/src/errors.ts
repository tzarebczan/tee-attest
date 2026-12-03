// Two families of failure, and they are handled differently:
//   - infrastructure (`retryable: true`): a network or verifier hiccup. Safe to try again.
//   - rejections: the enclave or a reply failed a check. Never retried; nothing is sent.
// `code` is stable across languages (see spec/SPEC.md).

export type ErrorCode =
  | "evidence_unavailable"
  | "evidence_malformed"
  | "verifier_unavailable"
  | "attestation_rejected"
  | "measurements_changed"
  | "signature_unavailable"
  | "signature_mismatch"
  | "e2ee_failed"
  | "reply_unsealed"
  | "transport_stopped"
  | "unsupported_request"
  | "network_error";

export class TeeError extends Error {
  readonly code: ErrorCode;
  readonly retryable: boolean;
  constructor(code: ErrorCode, message: string, options: { retryable?: boolean; cause?: unknown } = {}) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = "TeeError";
    this.code = code;
    this.retryable = options.retryable ?? false;
  }
}

export class AttestationRejected extends TeeError {
  readonly failures: readonly string[];
  readonly report: string;
  constructor(provider: string, model: string, failures: readonly string[], report: string, code: ErrorCode = "attestation_rejected") {
    super(code, `TEE attestation rejected for ${provider}/${model}: ${failures.join("; ")}`);
    this.name = "AttestationRejected";
    this.failures = failures;
    this.report = report;
  }
}

/** True for a TeeError (or a look-alike crossing a realm), and, when `code` is given, only with that code. Looks through `cause` chains (an SDK may wrap the error). */
export const isTeeError = (error: unknown, code?: ErrorCode): error is TeeError => teeErrorOf(error, code) !== undefined;

/** The first TeeError in `error` or its `cause` chain (with `code`, if given). */
export function teeErrorOf(error: unknown, code?: ErrorCode): TeeError | undefined {
  for (let e: unknown = error, depth = 0; typeof e === "object" && e !== null && depth < 8; e = (e as { cause?: unknown }).cause, depth++) {
    const candidate = e as TeeError;
    const looks = e instanceof TeeError || (typeof candidate.code === "string" && typeof candidate.retryable === "boolean");
    if (looks && (code === undefined || candidate.code === code)) return candidate;
  }
  return undefined;
}
