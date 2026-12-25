import { type Host, type Request } from "./model.ts";
import type { ErrorInfo, Inspection, ProviderInfo, Verdict, VersionInfo } from "./types.ts";
/** The package version: this implementation has no version of its own. */
export declare const ENGINE: {
    readonly name: "tee-attest-js";
    readonly version: "0.1.0";
};
/** Verify a parsed request with the provider adapter its `provider` names. Never throws for bad evidence. */
export declare function verifyRequest(request: Request, host: Host): Promise<Verdict>;
/** What a request's evidence says before anything is verified. Throws VerifyError when it cannot be read. */
export declare function inspectRequest(request: Request, host: Host): Inspection;
export declare function providersCall(text: string): {
    providers: ProviderInfo[];
} | {
    error: ErrorInfo;
};
export declare function exporterCallJson(text: string): {
    value: string;
} | {
    error: ErrorInfo;
};
export declare function workloadDigestCallJson(text: string): {
    value: string;
} | {
    error: ErrorInfo;
};
export declare function version(): VersionInfo;
/**
 * The JSON interface every surface shares (UNIVERSAL §10): `op` is `verify`, `inspect`,
 * `providers`, `tls13_exporter`, `workload_digest` or `version`, and `text` is the call as JSON text. A call that
 * does not parse is an `unsupported_request` error; for `verify` that is a verdict that is not ok.
 */
export declare function callText(op: string, text: string): Promise<unknown>;
