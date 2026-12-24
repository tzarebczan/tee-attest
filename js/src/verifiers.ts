// The outside facts verification rests on, as one replaceable interface:
//   tdxQuote    is this Intel TDX quote genuine, and what is the platform's TCB status? (Intel DCAP)
//   gpuEvidence is this NVIDIA GPU evidence genuine and bound to our nonce? (NVIDIA NRAS)
//   tlsSpki     which public key does a host actually present? (Node only; a page cannot see it)
// Tests replace these; nothing else touches the network to decide a verdict.

import dcap from "@phala/dcap-qvl";
import { decodeProtectedHeader, importJWK, jwtVerify } from "jose";
import { sha256Hex } from "./crypto.ts";
import { TeeError } from "./errors.ts";
import { fromHex, toHex } from "./hex.ts";
import { checkX5cPinned } from "./x509.ts";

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
  /** Supply PCS collateral from a host fetcher. DCAP still verifies it under Intel's root. */
  getCollateral?: (quoteHex: string) => Promise<unknown>;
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
      const key = `${toHex(bytes.subarray(0, 8))}:${sha256Hex(quote.rawCertChain())}`; // header (version, TEE type) + platform
      let hit = cache.get(key);
      if (!hit || Date.now() - hit.at > ttl) {
        hit = { at: Date.now(), collateral: options.getCollateral ? options.getCollateral(quoteHex) : dcap.getCollateral(pccsUrl, bytes) };
        const mine = hit;
        hit.collateral.catch(() => {
          if (cache.get(key) === mine) cache.delete(key);
        });
        if (ttl > 0) cache.set(key, hit);
      }
      const collateral = await hit.collateral;
      verified = dcap.verify(bytes, collateral as never, Math.floor(Date.now() / 1000)) as never;
    } catch (cause) {
      if (cause instanceof TeeError) throw cause;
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
export const NVIDIA_NRAS_INTERMEDIATES: readonly string[] = [
  "fd32837f954e2c45db073105166dfe6985ae0480bb113fba63b091a75affe896",
  "ba14d00377699189b6762c22c744a9dbdc62aa9396097ada7150426c6ff39afc",
];

type Jwk = { kid?: string; kty?: string; crv?: string; x?: string; y?: string; x5c?: string[]; use?: string; alg?: string };

/**
 * NVIDIA Remote Attestation Service (SPEC §4). The response shape is checked whole;
 * every token (overall and per GPU) must verify against NVIDIA's keys (ES384, NVIDIA's
 * issuer, an unexpired exp), chosen by kid; the overall result must be true and the
 * overall token must carry our nonce.
 */
export function nrasVerifier(options: NrasOptions = {}): Verifiers["gpuEvidence"] {
  const url = options.url ?? NRAS_URL;
  const doFetch = options.fetch ?? globalThis.fetch.bind(globalThis);
  const jwksUrl = options.jwksUrl ?? NRAS_JWKS_URL;
  const relayed = new URL(jwksUrl).origin !== new URL(NRAS_JWKS_URL).origin;
  const pins = options.pinnedIntermediates ?? NVIDIA_NRAS_INTERMEDIATES;
  const ttl = options.jwksTtlMs ?? 10 * 60_000;
  let keySet: { at: number; keys: Promise<Jwk[]> } | undefined;
  const unavailable = (why: string, cause?: unknown) => new TeeError("verifier_unavailable", `NVIDIA key set unavailable: ${why}`, { retryable: true, cause });
  const loadKeys = (fresh: boolean): Promise<Jwk[]> => {
    if (!fresh && keySet && Date.now() - keySet.at < ttl) return keySet.keys;
    const keys = (async () => {
      let response: Response;
      try {
        response = await doFetch(jwksUrl, { headers: { accept: "application/json" }, redirect: "error" });
      } catch (cause) {
        throw unavailable(String(cause), cause);
      }
      if (!response.ok) throw unavailable(`HTTP ${response.status}`);
      let body: { keys?: unknown };
      try {
        body = (await response.json()) as { keys?: unknown };
      } catch (cause) {
        throw unavailable("not JSON", cause);
      }
      if (!Array.isArray(body.keys)) throw unavailable("no keys array");
      return body.keys as Jwk[];
    })();
    keySet = { at: Date.now(), keys };
    keys.catch(() => {
      if (keySet?.keys === keys) keySet = undefined;
    });
    return keys;
  };
  const keyFor = async (kid: string) => {
    let matches = (await loadKeys(false)).filter((k) => k.kid === kid);
    // NVIDIA rotates keys often: one refetch for a kid we have not seen.
    if (matches.length === 0) matches = (await loadKeys(true)).filter((k) => k.kid === kid);
    if (matches.length !== 1) return { error: matches.length ? `kid ${kid} names several keys` : `no NVIDIA key has kid ${kid}` };
    const jwk = matches[0] as Jwk;
    if (jwk.kty !== "EC" || jwk.crv !== "P-384" || (jwk.use !== undefined && jwk.use !== "sig")) return { error: `key ${kid} is not a P-384 signing key` };
    if (relayed) {
      try {
        await checkX5cPinned(jwk, pins);
      } catch (cause) {
        return { error: `the relayed key ${kid} is not NVIDIA's: ${(cause as Error).message}` };
      }
    }
    try {
      return { key: await importJWK({ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y } as never, "ES384") };
    } catch (cause) {
      throw unavailable(`key ${kid} does not import`, cause);
    }
  };
  return async (payload, nonce) => {
    let evidence: { nonce?: unknown };
    try {
      evidence = JSON.parse(payload) as { nonce?: unknown };
    } catch {
      return { pass: false, detail: "GPU evidence is not JSON" };
    }
    if (typeof evidence?.nonce !== "string" || evidence.nonce.toLowerCase() !== nonce) return { pass: false, detail: "GPU evidence nonce is not ours" };
    let response: Response;
    try {
      response = await doFetch(url, { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: payload, redirect: "error" });
    } catch (cause) {
      throw new TeeError("verifier_unavailable", `NRAS unreachable: ${String(cause)}`, { retryable: true, cause });
    }
    const body = await response.text();
    if (response.status >= 500 || response.status === 429)
      throw new TeeError("verifier_unavailable", `NRAS HTTP ${response.status}`, { retryable: true });
    if (response.status !== 200) return { pass: false, detail: `NRAS rejected the evidence (HTTP ${response.status})` };
    // Exactly [["JWT", overall], { "GPU-0": token, ... }].
    let overall: string;
    let detached: string[];
    try {
      const parsed = JSON.parse(body) as unknown;
      if (!Array.isArray(parsed) || parsed.length !== 2) throw new Error();
      const [head, rest] = parsed as [unknown, unknown];
      if (!Array.isArray(head) || head.length !== 2 || head[0] !== "JWT" || typeof head[1] !== "string") throw new Error();
      if (typeof rest !== "object" || rest === null || Array.isArray(rest)) throw new Error();
      const values = Object.values(rest as Record<string, unknown>);
      if (values.length === 0 || values.some((t) => typeof t !== "string")) throw new Error();
      overall = head[1];
      detached = values as string[];
    } catch {
      return { pass: false, detail: "NRAS response does not have the expected shape" };
    }
    let overallClaims: Record<string, unknown> | undefined;
    for (const token of [overall, ...detached]) {
      let kid: unknown;
      try {
        kid = decodeProtectedHeader(token).kid;
      } catch {
        return { pass: false, detail: "an NRAS token is not a JWT" };
      }
      if (typeof kid !== "string" || kid === "") return { pass: false, detail: "an NRAS token names no key (kid)" };
      const found = await keyFor(kid);
      if ("error" in found) return { pass: false, detail: found.error as string };
      try {
        const { payload: claims } = await jwtVerify(token, found.key, { issuer: NRAS_ISSUER, algorithms: ["ES384"], requiredClaims: ["exp"] });
        if (token === overall) overallClaims = claims as Record<string, unknown>;
      } catch (cause) {
        return { pass: false, detail: `an NRAS token did not verify against NVIDIA's key: ${(cause as Error).message}` };
      }
    }
    const claims = overallClaims as Record<string, unknown>;
    if (claims["x-nvidia-overall-att-result"] !== true) return { pass: false, detail: "NRAS overall result is not true" };
    if (typeof claims.eat_nonce !== "string" || claims.eat_nonce.toLowerCase() !== nonce) return { pass: false, detail: "the NRAS token does not carry our nonce" };
    return { pass: true, detail: `NRAS overall result true, nonce bound; ${1 + detached.length} token(s) signed by NVIDIA${relayed ? " (relayed keys chained to a pinned NVIDIA intermediate)" : ""}` };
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
