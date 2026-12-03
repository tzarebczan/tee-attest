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

export const isTeeError = (error: unknown, code?: ErrorCode): error is TeeError =>
  error instanceof TeeError || (typeof error === "object" && error !== null && typeof (error as TeeError).code === "string" && (code === undefined || (error as TeeError).code === code));
