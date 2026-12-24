// Cloudflare Workers entry: the same router, with the engine imported as a compiled module.
//
// Everything that decides a verdict comes from the Worker's own bindings (wrangler.toml and
// secrets), never from a request:
//   RECEIPT_KEY     secret: a private Ed25519 JWK as JSON; when set, receipts are signed
//   RECEIPT_ISSUER  the `iss` of receipts
//   ALLOW_ORIGIN    the access-control-allow-origin to send (default *)
//   ANCHORS         JSON: roots in place of the vendors' (tests, a private PKI)
//   PROVIDERS       JSON: a list of provider descriptors to register
//   COLLATERAL      a KV namespace; with it the collateral cache outlives the isolate

import { engine } from "@tzarebczan/tee-attest-wasm/workerd";
import { createCollateralSource, createRouter, importReceiptKey } from "./src/index.js";

const fromJson = (value) => (typeof value === "string" && value !== "" ? JSON.parse(value) : undefined);

/** A KV namespace as a collateral store. */
const kvStore = (kv) => ({
  get: (key) => kv.get(key),
  // KV keeps nothing for less than a minute.
  set: (key, value, ttlSeconds) => kv.put(key, value, { expirationTtl: Math.max(60, ttlSeconds) }),
});

async function build(env) {
  const anchors = fromJson(env.ANCHORS);
  const providers = fromJson(env.PROVIDERS);
  const key = env.RECEIPT_KEY ? await importReceiptKey(env.RECEIPT_KEY) : undefined;
  return createRouter({
    engine,
    collateral: createCollateralSource({
      fetch: (url, init) => fetch(url, init),
      ...(env.COLLATERAL ? { store: kvStore(env.COLLATERAL) } : {}),
    }),
    host: { ...(anchors ? { anchors } : {}), ...(providers ? { providers } : {}) },
    ...(env.ALLOW_ORIGIN !== undefined ? { allowOrigin: env.ALLOW_ORIGIN } : {}),
    ...(key ? { receipts: { ...key, issuer: env.RECEIPT_ISSUER } } : {}),
    onError: (error) => console.error("tee-attest-router:", error?.message ?? error),
  });
}

/** Built on the first request: a Worker has its bindings only then. One per isolate. */
let routerPromise;

export default {
  async fetch(request, env) {
    let router;
    try {
      routerPromise ??= build(env).catch((error) => {
        routerPromise = undefined;
        throw error;
      });
      router = await routerPromise;
    } catch (error) {
      console.error("tee-attest-router: bad configuration:", error?.message ?? error);
      return new Response(JSON.stringify({ error: { code: "internal_error", message: "the router is not configured" } }), {
        status: 500,
        headers: { "content-type": "application/json", "cache-control": "no-store" },
      });
    }
    return router.fetch(request);
  },
};
