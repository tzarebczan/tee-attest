import { ENGINE } from "./engine.ts";
import { CHANNEL_BINDING_LABEL, CHANNEL_BINDING_LENGTH } from "./exporter.ts";
import type { ErrorInfo, Hex, Host, Inspection, ProviderInfo, Request, Verdict, VersionInfo, WorkloadManifest } from "./types.ts";
export type * from "./types.ts";
export { CHANNEL_BINDING_LABEL, CHANNEL_BINDING_LENGTH, ENGINE };
/** The engine could not answer a call that has no verdict to carry the reason (`providers`, `tls13Exporter`). */
export declare class EngineError extends Error {
    constructor(message: string);
}
/** The host's part of a call. The engine has no clock of its own: the time comes from here. */
export declare function hostAt(host?: Host): Host & {
    now: number;
};
/**
 * One call of the JSON interface (UNIVERSAL §10): `op` is `verify`, `inspect`, `providers`,
 * `tls13_exporter`, `workload_digest` or `version`. The input is read as its JSON text, exactly as the Rust
 * engine reads it. Never throws for a bad request: that is an error in the answer.
 */
export declare function call(op: string, input?: unknown): Promise<unknown>;
/** Verify evidence. `host.now` defaults to this machine's time. Never throws for bad evidence: that is a verdict. */
export declare function verify(request: Request, host?: Host): Promise<Verdict>;
/** Read evidence without verifying it, and list the collateral a verification needs. */
export declare function inspect(request: Request, host?: Host): Promise<Inspection | {
    error: ErrorInfo;
}>;
/** The providers this engine knows, with the host's own after them. Throws EngineError for a registry it refuses. */
export declare function providers(host?: Host): ProviderInfo[];
/** RFC 8446 §7.5 exporter from a connection's exporter master secret (all hex). Throws EngineError for input it refuses. */
export declare function tls13Exporter(args: {
    hash: "sha256" | "sha384";
    exporterMasterSecret: Hex;
    label?: string;
    context?: Hex;
    length?: number;
}): Hex;
/**
 * The digest of a `workload/v1` manifest (UNIVERSAL §8.3): what a guest binds into its evidence
 * and a caller pins as `expect.workload_digest`. Throws EngineError for a malformed manifest.
 */
export declare function computeWorkloadDigest(manifest: WorkloadManifest): string;
/** The engine's name and version, the hardware it verifies and the roots it pins. */
export declare function version(): VersionInfo;
