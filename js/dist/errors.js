// Two families of failure, and they are handled differently:
//   - infrastructure (`retryable: true`): a network or verifier hiccup. Safe to try again.
//   - rejections: the enclave or a reply failed a check. Never retried; nothing is sent.
// `code` is stable across languages (see spec/SPEC.md).
export class TeeError extends Error {
    code;
    retryable;
    constructor(code, message, options = {}) {
        super(message, options.cause === undefined ? undefined : { cause: options.cause });
        this.name = "TeeError";
        this.code = code;
        this.retryable = options.retryable ?? false;
    }
}
export class AttestationRejected extends TeeError {
    failures;
    report;
    constructor(provider, model, failures, report, code = "attestation_rejected") {
        super(code, `TEE attestation rejected for ${provider}/${model}: ${failures.join("; ")}`);
        this.name = "AttestationRejected";
        this.failures = failures;
        this.report = report;
    }
}
/** True for a TeeError (or a look-alike crossing a realm), and, when `code` is given, only with that code. Looks through `cause` chains (an SDK may wrap the error). */
export const isTeeError = (error, code) => teeErrorOf(error, code) !== undefined;
/** The first TeeError in `error` or its `cause` chain (with `code`, if given). */
export function teeErrorOf(error, code) {
    for (let e = error, depth = 0; typeof e === "object" && e !== null && depth < 8; e = e.cause, depth++) {
        const candidate = e;
        const looks = e instanceof TeeError || (typeof candidate.code === "string" && typeof candidate.retryable === "boolean");
        if (looks && (code === undefined || candidate.code === code))
            return candidate;
    }
    return undefined;
}
//# sourceMappingURL=errors.js.map