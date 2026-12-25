// The HTTP API, as one fetch handler: (Request) => Promise<Response>.
//
// A verdict is an answer, also when it rejects: it comes back with 200. The exception is
// `verifier_unavailable`, which is 503 with Retry-After, because asking again can help.
// What a request cannot do: set the time, set a trust root, or register a provider.
// Only the raw collateral GET accepts a URL, under a closed vendor allowlist.

import { isObject, nestsDeeperThan, text } from "./bytes.js";
import { CollateralError } from "./collateral.js";
import { rawTarget } from "./raw.js";
import { signReceipt } from "./receipt.js";
import { createVerifier } from "./verify.js";

const MAX_DEPTH = 64;
/** Fields of the engine's host. They are named in the refusal so a caller learns why. */
const HOST_FIELDS = ["host", "now", "anchors", "providers"];

class HttpError extends Error {
  constructor(status, code, message, headers = {}) {
    super(message);
    this.status = status;
    this.code = code;
    this.headers = headers;
  }
}

const unsupported = (message, status = 400) => new HttpError(status, "unsupported_request", message);

/** Read a body, stopping at the limit: the size is checked while reading, not after. */
async function readBody(request, limit) {
  const declared = request.headers.get("content-length");
  if (declared !== null && !/^\d+$/.test(declared)) throw unsupported("content-length is not a number");
  if (declared !== null && Number(declared) > limit) throw unsupported(`the body may be at most ${limit} bytes`, 413);
  const reader = request.body?.getReader();
  if (!reader) return new Uint8Array(0);
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      await reader.cancel().catch(() => {});
      throw unsupported(`the body may be at most ${limit} bytes`, 413);
    }
    chunks.push(value);
  }
  const out = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.byteLength;
  }
  return out;
}

/** The JSON object of a POST, with exactly the fields this path takes. */
async function readJson(request, limit, allowed) {
  const bytes = await readBody(request, limit);
  let body;
  try {
    body = JSON.parse(text(bytes));
  } catch {
    throw unsupported("the body is not JSON");
  }
  if (!isObject(body)) throw unsupported("the body must be a JSON object");
  if (nestsDeeperThan(body, MAX_DEPTH)) throw unsupported(`the body nests deeper than ${MAX_DEPTH} levels`);
  for (const key of Object.keys(body)) {
    if (HOST_FIELDS.includes(key)) throw unsupported(`${key} is not taken from a request: the time, the trust anchors and the providers are set by the router's operator`);
    if (!allowed.includes(key)) throw unsupported(`unknown field; this path takes ${allowed.join(" and ")}`);
  }
  if (!isObject(body.request)) throw unsupported("request must be an object");
  return body;
}

/**
 * @param {{
 *   engine?: import("@tzarebczan/tee-attest-wasm").Engine,
 *   pool?: import("@tzarebczan/tee-attest-wasm").VerifierPool,
 *   collateral?: Parameters<typeof createVerifier>[0]["collateral"] & { raw?: ReturnType<typeof import("./collateral.js").createCollateralSource>["raw"] },
 *   host?: import("./verify.js").HostOptions,
 *   now?: () => number,
 *   receipts?: { privateKey: CryptoKey, kid: string, publicJwk: object, issuer?: string },
 *   maxBodyBytes?: number,
 *   allowOrigin?: string | null,
 *   retryAfterSeconds?: number,
 *   onError?: (error: unknown) => void,
 * }} options `collateral`: a source from createCollateralSource; without one the router never
 *   fetches. `receipts`: a key from importReceiptKey or generateReceiptKey; without one no
 *   receipt is signed. `retryAfterSeconds`: the Retry-After of a 503 when the vendor named none.
 * @returns {{ fetch(request: Request): Promise<Response>, stats(): object }}
 */
export function createRouter(options) {
  const verifier = createVerifier(options);
  const maxBodyBytes = options.maxBodyBytes ?? 2 * 1024 * 1024;
  const allowOrigin = options.allowOrigin === undefined ? "*" : options.allowOrigin;
  const defaultRetry = options.retryAfterSeconds ?? 30;
  const receipts = options.receipts;
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  const verdicts = { ok: 0, attestation_rejected: 0, measurements_changed: 0, workload_digest_missing: 0, workload_digest_mismatch: 0, evidence_malformed: 0, unsupported_request: 0, verifier_unavailable: 0 };

  const stats = () => ({ collateral: verifier.stats(), verdicts: { ...verdicts } });

  function json(status, body, headers = {}) {
    return new Response(JSON.stringify(body), {
      status,
      headers: {
        "content-type": "application/json",
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
        ...(allowOrigin ? { "access-control-allow-origin": allowOrigin } : {}),
        ...headers,
      },
    });
  }

  const unavailableHeaders = (seconds) => ({ "retry-after": String(Number.isFinite(seconds) ? Math.max(1, Math.ceil(seconds)) : defaultRetry) });

  async function verify(request) {
    const body = await readJson(request, maxBodyBytes, ["request", "receipt"]);
    if (body.receipt !== undefined && typeof body.receipt !== "boolean") throw unsupported("receipt must be true or false");
    if (body.receipt === true && !receipts) throw unsupported("this router does not sign receipts");
    const { verdict, collateral, at } = await verifier.verify(body.request);
    if (Object.hasOwn(verdicts, verdict.result)) verdicts[verdict.result]++;
    const answer = { verdict, collateral };
    if (body.receipt === true) {
      answer.receipt = await signReceipt({ verdict, request: body.request, verifiedAt: at }, receipts, { issuer: receipts.issuer, now: now() });
    }
    if (verdict.result !== "verifier_unavailable") return json(200, answer);
    return json(503, answer, unavailableHeaders(verdict.error?.retry_after_seconds));
  }

  async function collateralFor(request) {
    const body = await readJson(request, maxBodyBytes, ["request"]);
    for (const key of Object.keys(body.request)) {
      if (key !== "provider" && key !== "evidence") throw unsupported("request takes provider and evidence here: this path fetches collateral and verifies nothing");
    }
    const { error, ...found } = await verifier.collateralFor(body.request);
    if (!error) return json(200, found);
    if (error.code !== "verifier_unavailable") return json(400, { error: { code: error.code, message: error.message } });
    const { hardware, needs } = found;
    return json(503, { error, hardware, needs }, unavailableHeaders(error.retry_after_seconds));
  }

  async function rawCollateral(request) {
    const url = new URL(request.url);
    if (!/^\?url=[^&]+$/.test(url.search) || url.href.includes("#")) throw unsupported("expected exactly one url parameter");
    const value = url.searchParams.get("url");
    // Enforce the HTTP allowlist even with a custom source. The built-in source also
    // validates its own callers, which can use it independently of this router.
    if (!rawTarget(value)) throw unsupported("expected an allowlisted vendor collateral URL");
    if (!options.collateral?.raw) {
      throw new HttpError(503, "verifier_unavailable", "no raw collateral source configured", unavailableHeaders());
    }
    try {
      const { body, headers, cacheControl } = await options.collateral.raw(value);
      const out = new Headers(headers);
      out.set("cache-control", cacheControl);
      out.set("x-content-type-options", "nosniff");
      if (allowOrigin) {
        out.set("access-control-allow-origin", allowOrigin);
        const expose = Object.keys(headers).filter((name) => name.endsWith("-issuer-chain"));
        if (expose.length) out.set("access-control-expose-headers", expose.join(", "));
      }
      return new Response(body, { headers: out });
    } catch (error) {
      if (!(error instanceof CollateralError)) throw error;
      if (error.code === "not_allowed") throw unsupported(error.message);
      if (error.code === "not_found") throw new HttpError(404, error.code, error.message);
      if (error.code === "rate_limited" || error.code === "busy") {
        throw new HttpError(503, error.code, error.message, unavailableHeaders(error.retryAfterSeconds));
      }
      throw new HttpError(502, error.code, error.message);
    }
  }

  /** @type {Record<string, Record<string, (request: Request) => Promise<Response> | Response>>} */
  const routes = {
    "/healthz": { GET: async () => json(200, { ok: true, engine: await verifier.engineInfo() }) },
    "/v1/providers": { GET: () => json(200, { providers: verifier.providers() }) },
    "/v1/keys": { GET: () => json(200, { keys: receipts ? [receipts.publicJwk] : [] }) },
    "/v1/stats": { GET: () => json(200, stats()) },
    "/v1/verify": { POST: verify },
    "/v1/collateral": { GET: rawCollateral, POST: collateralFor },
  };

  async function handle(request) {
    let path;
    try {
      path = new URL(request.url).pathname;
    } catch {
      throw unsupported("the request has no valid address");
    }
    const route = Object.hasOwn(routes, path) ? routes[path] : undefined;
    if (!route) throw new HttpError(404, "not_found", "no such path");
    const allow = `${Object.keys(route).join(", ")}, OPTIONS`;
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          allow,
          "cache-control": "no-store",
          ...(allowOrigin ? { "access-control-allow-origin": allowOrigin, "access-control-allow-methods": allow, "access-control-allow-headers": "content-type", "access-control-max-age": "86400" } : {}),
        },
      });
    }
    if (!Object.hasOwn(route, request.method)) throw new HttpError(405, "method_not_allowed", `this path takes ${allow}`, { allow });
    return route[request.method](request);
  }

  return {
    async fetch(request) {
      try {
        return await handle(request);
      } catch (error) {
        if (error instanceof HttpError) return json(error.status, { error: { code: error.code, message: error.message } }, error.headers);
        // Neither the cause nor the request is put in the answer: both may hold what is not ours to show.
        options.onError?.(error);
        return json(500, { error: { code: "internal_error", message: "the router could not answer" } });
      }
    },
    stats,
  };
}
