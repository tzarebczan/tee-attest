// The universal engine in TypeScript (spec/UNIVERSAL.md): one request in, one verdict out.
//
// A second implementation of the contract the Rust engine (rust/core, also built to
// WebAssembly) implements, held to the same vectors. It runs in Node and in a browser, never
// touches the network, and reads the time only as the default of `host.now`.

import { ENGINE, callText, exporterCallJson, providersCall, version as engineVersion, workloadDigestCallJson } from "./engine.ts";
import { CHANNEL_BINDING_LABEL, CHANNEL_BINDING_LENGTH } from "./exporter.ts";
import type { ErrorInfo, Hex, Host, Inspection, ProviderInfo, Request, Verdict, VersionInfo, WorkloadManifest } from "./types.ts";

export type * from "./types.ts";
export { CHANNEL_BINDING_LABEL, CHANNEL_BINDING_LENGTH, ENGINE };

/** The engine could not answer a call that has no verdict to carry the reason (`providers`, `tls13Exporter`). */
export class EngineError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EngineError";
  }
}

/** The host's part of a call. The engine has no clock of its own: the time comes from here. */
export function hostAt(host?: Host): Host & { now: number } {
  return { ...host, now: host?.now ?? Math.floor(Date.now() / 1000) };
}

/**
 * Where in a request JSON would silently change what the caller wrote: `undefined`, a function
 * and a symbol are left out, and a number that is not finite is written as `null`. Either would
 * drop an expectation or a limit the caller believes is checked. A BigInt cannot be written at
 * all. Nesting past 64 levels is refused too, so that a request that contains itself ends.
 */
function lossyAt(value: unknown, path: string, depth = 0): string | undefined {
  if (value === undefined || typeof value === "function" || typeof value === "symbol" || typeof value === "bigint") return path;
  if (typeof value === "number") return Number.isFinite(value) ? undefined : path;
  if (value === null || typeof value !== "object") return undefined;
  if (depth > 64) return path;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const at = `${path}[${i}]`;
      if (!(i in value)) return at;
      const found = lossyAt(value[i], at, depth + 1);
      if (found !== undefined) return found;
    }
    return undefined;
  }
  for (const [key, item] of Object.entries(value)) {
    const found = lossyAt(item, `${path}.${key}`, depth + 1);
    if (found !== undefined) return found;
  }
  return undefined;
}

/**
 * The error for a request that cannot be written as JSON without loss, or undefined when it
 * can. Such a request is refused here, before the engine reads a weaker one.
 */
function refusal(request: unknown): ErrorInfo | undefined {
  const at = lossyAt(request, "request");
  if (at === undefined) return undefined;
  return { code: "unsupported_request", message: `${at} is undefined or not a finite number: JSON would drop it, and with it a check the request asks for` };
}

const refusedVerdict = (request: unknown, error: ErrorInfo): Verdict => ({
  ok: false,
  result: "unsupported_request",
  provider: typeof (request as { provider?: unknown } | null)?.provider === "string" ? (request as { provider: string }).provider : "",
  trust_anchors: "production",
  checks: [],
  facts: {},
  measurements: {},
  error,
  engine: { ...ENGINE },
});

const requestOf = (input: unknown): unknown => (typeof input === "object" && input !== null && "request" in input ? (input as { request: unknown }).request : null);

/**
 * One call of the JSON interface (UNIVERSAL §10): `op` is `verify`, `inspect`, `providers`,
 * `tls13_exporter`, `workload_digest` or `version`. The input is read as its JSON text, exactly as the Rust
 * engine reads it. Never throws for a bad request: that is an error in the answer.
 */
export async function call(op: string, input?: unknown): Promise<unknown> {
  if (op === "verify" || op === "inspect") {
    const refused = refusal(requestOf(input));
    if (refused) return op === "verify" ? refusedVerdict(requestOf(input), refused) : { error: refused };
  }
  let text: string;
  try {
    text = JSON.stringify(input ?? {}) ?? "";
  } catch {
    // A value JSON cannot carry (a BigInt, a cycle) is answered like text that does not parse.
    text = "not JSON";
  }
  return callText(String(op), text);
}

/** Verify evidence. `host.now` defaults to this machine's time. Never throws for bad evidence: that is a verdict. */
export async function verify(request: Request, host?: Host): Promise<Verdict> {
  const refused = refusal(request);
  if (refused) return refusedVerdict(request, refused);
  return (await call("verify", { request, host: hostAt(host) })) as Verdict;
}

/** Read evidence without verifying it, and list the collateral a verification needs. */
export async function inspect(request: Request, host?: Host): Promise<Inspection | { error: ErrorInfo }> {
  const refused = refusal(request);
  if (refused) return { error: refused };
  return (await call("inspect", { request, host: hostAt(host) })) as Inspection | { error: ErrorInfo };
}

/** The providers this engine knows, with the host's own after them. Throws EngineError for a registry it refuses. */
export function providers(host?: Host): ProviderInfo[] {
  const answer = providersCall(JSON.stringify(host ? { host: hostAt(host) } : {}));
  if ("error" in answer) throw new EngineError(answer.error.message);
  return answer.providers;
}

/** RFC 8446 §7.5 exporter from a connection's exporter master secret (all hex). Throws EngineError for input it refuses. */
export function tls13Exporter(args: { hash: "sha256" | "sha384"; exporterMasterSecret: Hex; label?: string; context?: Hex; length?: number }): Hex {
  const { hash, exporterMasterSecret, label = CHANNEL_BINDING_LABEL, context = "", length = CHANNEL_BINDING_LENGTH } = args;
  const answer = exporterCallJson(JSON.stringify({ hash, exporter_master_secret: exporterMasterSecret, label, context, length }) ?? "");
  if ("error" in answer) throw new EngineError(answer.error.message);
  return answer.value;
}

/**
 * The digest of a `workload/v1` manifest (UNIVERSAL §8.3): what a guest binds into its evidence
 * and a caller pins as `expect.workload_digest`. Throws EngineError for a malformed manifest.
 */
export function computeWorkloadDigest(manifest: WorkloadManifest): string {
  const lossy = lossyAt(manifest, "manifest");
  if (lossy !== undefined) throw new EngineError(`${lossy} is undefined or not a finite number`);
  const answer = workloadDigestCallJson(JSON.stringify({ manifest }));
  if ("error" in answer) throw new EngineError(answer.error.message);
  return answer.value;
}

/** The engine's name and version, the hardware it verifies and the roots it pins. */
export function version(): VersionInfo {
  return engineVersion();
}
