// The outside facts verification rests on, as one replaceable interface:
//   tdxQuote    is this Intel TDX quote genuine, and what is the platform's TCB status? (Intel DCAP)
//   gpuEvidence is this NVIDIA GPU evidence genuine and bound to our nonce? (NVIDIA NRAS)
//   tlsSpki     which public key does a host actually present? (Node only; a page cannot see it)
// Tests replace these; nothing else touches the network to decide a verdict.

import dcap from "@phala/dcap-qvl";
import { createRemoteJWKSet, decodeJwt, jwtVerify } from "jose";
import { sha256Hex } from "./crypto.ts";
import { TeeError } from "./errors.ts";
import { fromHex, toHex } from "./hex.ts";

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
export const INTEL_PCS_URL = "https://api.trustedservices.intel.com";
export const NRAS_URL = "https://nras.attestation.nvidia.com/v3/attest/gpu";
export const NRAS_ISSUER = "https://nras.attestation.nvidia.com";
export const NRAS_JWKS_URL = "https://nras.attestation.nvidia.com/.well-known/jwks.json";

const looksLikeNetwork = (message: string) =>
  /fetch|network|timeout|timed out|ECONN|ENOTFOUND|EAI_AGAIN|socket|HTTP 5\d\d|status 5\d\d|429|Failed to/i.test(message);

export interface DcapOptions {
  /** PCS/PCCS base URL. Default Intel's. Point a browser at a same-origin proxy of Intel's (no CORS there). */
  pccsUrl?: string;
  /** Collateral is reused this long per platform (by PCK chain). Default 1h; 0 disables. */
  collateralTtlMs?: number;
}

/** Intel DCAP quote verification with Phala's pure-JS `dcap-qvl` (runs in Node and browsers). */
export function dcapVerifier(options: DcapOptions = {}): Verifiers["tdxQuote"] {
  const pccsUrl = options.pccsUrl ?? INTEL_PCS_URL;
  const ttl = options.collateralTtlMs ?? 60 * 60_000;
  const cache = new Map<string, { at: number; collateral: Promise<unknown> }>();
  return async (quoteHex) => {
    const bytes = fromHex(quoteHex);
    let verified: { status: string; advisory_ids?: string[]; report: { type?: string; data?: Record<string, Uint8Array> } & Record<string, unknown> };
    try {
      const quote = dcap.Quote.parse(bytes);
      const key = sha256Hex(quote.rawCertChain());
      let hit = cache.get(key);
      if (!hit || Date.now() - hit.at > ttl) {
        hit = { at: Date.now(), collateral: dcap.getCollateral(pccsUrl, bytes) };
        hit.collateral.catch(() => cache.delete(key));
        if (ttl > 0) cache.set(key, hit);
      }
      const collateral = await hit.collateral;
      verified = dcap.verify(bytes, collateral as never, Math.floor(Date.now() / 1000)) as never;
    } catch (cause) {
      const message = String((cause as Error)?.message ?? cause);
      if (looksLikeNetwork(message)) throw new TeeError("verifier_unavailable", `Intel collateral unavailable: ${message}`, { retryable: true, cause });
      throw new Error(message);
    }
    const report = verified.report as unknown as { TD10?: Record<string, Uint8Array>; TD15?: { base: Record<string, Uint8Array> }; data?: Record<string, Uint8Array> };
    const td = report.data ?? report.TD10 ?? report.TD15?.base;
    if (!td?.tdAttributes || !td.reportData || !td.rtMr3 || !td.mrConfigId || !td.mrTd) throw new Error("not a TDX TD report");
    return {
      tcbStatus: String(verified.status),
      advisoryIds: verified.advisory_ids ?? [],
      // TDATTRIBUTES bit 0 is TUD.DEBUG.
      debugEnabled: ((td.tdAttributes[0] ?? 1) & 1) === 1,
      reportData: td.reportData,
      mrTd: td.mrTd,
      mrConfigId: td.mrConfigId,
      rtMr3: td.rtMr3,
    };
  };
}

export interface NrasOptions {
  url?: string;
  jwksUrl?: string;
  fetch?: typeof fetch;
}

/**
 * NVIDIA Remote Attestation Service. The returned tokens are checked here
 * against NVIDIA's published JWKS (signature, issuer-agnostic), the overall
 * result must be true, and the token's nonce must be ours.
 */
export function nrasVerifier(options: NrasOptions = {}): Verifiers["gpuEvidence"] {
  const url = options.url ?? NRAS_URL;
  const doFetch = options.fetch ?? globalThis.fetch.bind(globalThis);
  const jwks = createRemoteJWKSet(new URL(options.jwksUrl ?? NRAS_JWKS_URL), {
    [Symbol.for("jose.customFetch")]: options.fetch,
  } as never);
  return async (payload, nonce) => {
    let evidence: { nonce?: string };
    try {
      evidence = JSON.parse(payload) as { nonce?: string };
    } catch {
      return { pass: false, detail: "GPU evidence is not JSON" };
    }
    if ((evidence.nonce ?? "").toLowerCase() !== nonce) return { pass: false, detail: "GPU evidence nonce is not ours" };
    let response: Response;
    try {
      response = await doFetch(url, { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: payload });
    } catch (cause) {
      throw new TeeError("verifier_unavailable", `NRAS unreachable: ${String(cause)}`, { retryable: true, cause });
    }
    const body = await response.text();
    if (response.status >= 500 || response.status === 429)
      throw new TeeError("verifier_unavailable", `NRAS HTTP ${response.status}`, { retryable: true });
    if (response.status !== 200) return { pass: false, detail: `NRAS rejected the evidence (HTTP ${response.status})` };
    let tokens: string[];
    try {
      // [["JWT", overall], { "GPU-0": token, ... }]
      const parsed = JSON.parse(body) as unknown[];
      const overall = (parsed[0] as unknown[] | undefined)?.[1];
      const detached = Object.values((parsed[1] ?? {}) as Record<string, unknown>);
      tokens = [overall, ...detached].filter((t): t is string => typeof t === "string");
      if (typeof overall !== "string") throw new Error("no overall token");
    } catch {
      return { pass: false, detail: "NRAS response was not understood" };
    }
    try {
      for (const token of tokens) await jwtVerify(token, jwks, { issuer: NRAS_ISSUER, algorithms: ["ES384"] });
    } catch (cause) {
      if (looksLikeNetwork(String(cause))) throw new TeeError("verifier_unavailable", `NVIDIA JWKS unavailable: ${String(cause)}`, { retryable: true, cause });
      return { pass: false, detail: `an NRAS token's signature did not verify against NVIDIA's keys: ${(cause as Error).message}` };
    }
    const claims = decodeJwt(tokens[0] as string) as Record<string, unknown>;
    if (claims["x-nvidia-overall-att-result"] !== true) return { pass: false, detail: "NRAS overall result is not true" };
    const tokenNonce = typeof claims.eat_nonce === "string" ? claims.eat_nonce.toLowerCase() : undefined;
    if (tokenNonce !== undefined && tokenNonce !== nonce) return { pass: false, detail: "NRAS token nonce is not ours" };
    return { pass: true, detail: `NRAS overall result true; ${tokens.length} token(s) signed by NVIDIA${tokenNonce ? ", nonce bound" : ""}` };
  };
}

/** Default verifiers: Intel DCAP and NVIDIA NRAS, both checked locally. Add `tlsSpki` from `@tzarebczan/tee-attest/node` on a server. */
export function defaultVerifiers(options: { dcap?: DcapOptions; nras?: NrasOptions; tlsSpki?: Verifiers["tlsSpki"] } = {}): Verifiers {
  return {
    tdxQuote: dcapVerifier(options.dcap),
    gpuEvidence: nrasVerifier(options.nras),
    ...(options.tlsSpki ? { tlsSpki: options.tlsSpki } : {}),
  };
}

export { toHex };
