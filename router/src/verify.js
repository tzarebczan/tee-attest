// The engine plus a collateral source: a verification that fetches what the engine asks for.
//
// The engine has no network and no clock. This module gives it both, and nothing else: the
// time comes from `now`, the roots and the registered providers from the options this was
// built with. A request carries none of them (the engine refuses a request that tries).

import { unavailable } from "@tzarebczan/tee-attest-wasm";
import { isObject } from "./bytes.js";
import { CollateralError } from "./collateral.js";

const clock = () => Math.floor(Date.now() / 1000);

/** The hardware a list of needs is for. */
const hardwareOf = (needs) => (needs.some((need) => need?.kind === "intel-pcs-tdx") ? "tdx" : "sev-snp");

/** Whether the request came with collateral for this hardware. */
function broughtCollateral(request, hardware) {
  const collateral = isObject(request) && isObject(request.collateral) ? request.collateral : {};
  if (hardware === "tdx") return collateral.tdx !== undefined && collateral.tdx !== null;
  if (hardware === "sev-snp") return Array.isArray(collateral.snp_certs) && collateral.snp_certs.length > 0;
  return false;
}

const quotePassed = (verdict) => Array.isArray(verdict?.checks) && verdict.checks.some((check) => check.name === "quote" && check.ok === true);

/** The engine's verdict, with why its collateral could not be fetched. Still not ok, still `verifier_unavailable`. */
function stillUnavailable(verdict, error) {
  const known = error instanceof CollateralError;
  return {
    ...verdict,
    error: {
      ...verdict.error,
      // Only our own messages: an unknown failure may carry text that is not ours to show.
      collateral_error: known ? { code: error.code, message: error.message, retryable: error.retryable } : { code: "failed", message: "the collateral source failed", retryable: true },
      ...(known && Number.isFinite(error.retryAfterSeconds) ? { retry_after_seconds: Math.max(1, Math.ceil(error.retryAfterSeconds)) } : {}),
    },
  };
}

/**
 * @typedef {import("@tzarebczan/tee-attest-wasm").Verdict} Verdict
 * @typedef {import("@tzarebczan/tee-attest-wasm").Request} VerifyRequest
 * @typedef {"request" | "fetched" | "cache" | "none"} CollateralOrigin
 * @typedef {{ anchors?: import("@tzarebczan/tee-attest-wasm").Host["anchors"], providers?: import("@tzarebczan/tee-attest-wasm").ProviderDescriptor[] }} HostOptions
 * @typedef {ReturnType<typeof createVerifier>} Verifier
 */

/**
 * @param {{
 *   engine?: import("@tzarebczan/tee-attest-wasm").Engine,
 *   pool?: import("@tzarebczan/tee-attest-wasm").VerifierPool,
 *   collateral?: { forNeeds(needs: unknown): Promise<{ collateral: object, sources: { url: string, from: string }[], alternatives?: object[], cooldownError?: CollateralError }>, stats?: () => object },
 *   host?: HostOptions,
 *   now?: () => number,
 * }} options One of `engine` and `pool`; with both, the pool verifies. Without `collateral`
 *   nothing is ever fetched. `now` gives Unix seconds and defaults to this machine's clock.
 */
export function createVerifier(options) {
  const { engine, pool, collateral } = options ?? {};
  if (!engine && !pool) throw new TypeError("createVerifier needs an engine or a pool");
  const given = options.host ?? {};
  for (const key of Object.keys(given)) {
    if (key !== "anchors" && key !== "providers") throw new TypeError(`host.${key} is not an option: the time comes from now(), and only anchors and providers can be set`);
  }
  // Copied once: later changes to the caller's objects must not move the roots.
  const fixed = structuredClone({ ...(given.anchors ? { anchors: given.anchors } : {}), ...(given.providers ? { providers: given.providers } : {}) });
  const readClock = options.now ?? clock;

  function hostNow() {
    const now = readClock();
    if (!Number.isSafeInteger(now) || now < 0) throw new TypeError("now() must give Unix seconds as a whole number");
    return { ...fixed, now };
  }

  /** One engine call. A failure of the engine is a verdict that is not ok, never an exception. */
  async function call(op, request, host) {
    if (pool) return pool[op](request, host);
    try {
      return engine[op](request, host);
    } catch (error) {
      return unavailable(request, error?.name === "EngineError" ? error.message : "the engine could not be run");
    }
  }

  const withCollateral = (request, fetched) => ({
    ...request,
    collateral: { ...(isObject(request.collateral) ? request.collateral : {}), ...fetched },
  });

  return {
    /**
     * Verify a request, fetching the vendor collateral it lacks.
     *
     * `collateral` says where the collateral the verdict rests on came from: "request" (the
     * caller's own), "fetched" (a vendor was asked during this call), "cache", or "none"
     * (none was needed, or none could be had).
     *
     * @param {VerifyRequest} request
     * @returns {Promise<{ verdict: Verdict, collateral: CollateralOrigin, sources: { url: string, from: string }[], at: number }>}
     */
    async verify(request) {
      const host = hostNow();
      const done = (verdict, origin, sources = []) => ({ verdict, collateral: origin, sources, at: host.now });
      const first = await call("verify", request, host);
      const needs = first?.error?.needs;
      if (first?.result !== "verifier_unavailable" || !Array.isArray(needs) || needs.length === 0) {
        return done(first, broughtCollateral(request, first?.hardware) ? "request" : "none");
      }
      // A caller that sent its own collateral gets a verdict on that collateral.
      if (!collateral || broughtCollateral(request, hardwareOf(needs))) return done(first, "none");
      let fetched;
      try {
        fetched = await collateral.forNeeds(needs);
      } catch (error) {
        return done(stillUnavailable(first, error), "none");
      }
      const origin = fetched.sources.some((source) => source.from === "upstream") ? "fetched" : "cache";
      const verdict = await call("verify", withCollateral(request, fetched.collateral), host);
      if (!quotePassed(verdict)) {
        // The report did not say which product made it: the engine judges each candidate chain.
        for (const other of fetched.alternatives ?? []) {
          const next = await call("verify", withCollateral(request, other), host);
          if (quotePassed(next)) return done(next, origin, fetched.sources);
        }
        // The missing chain could be the one that signed this VCEK.
        if (fetched.cooldownError) return done(stillUnavailable(first, fetched.cooldownError), "none");
      }
      return done(verdict, origin, fetched.sources);
    },

    /**
     * What a verification of this evidence needs, fetched: for a caller that verifies with the
     * engine itself and cannot reach the vendors (a page: they send no CORS headers).
     * Verifies nothing.
     *
     * @param {{ provider: string, evidence: unknown }} request
     */
    async collateralFor(request) {
      const inspection = await call("inspect", request, hostNow());
      if (inspection?.error) return { error: inspection.error };
      const needs = Array.isArray(inspection?.needs) ? inspection.needs : [];
      const answer = { hardware: inspection.hardware, needs, collateral: {}, sources: [], alternatives: [] };
      if (needs.length === 0) return answer;
      if (!collateral) return { ...answer, error: { code: "verifier_unavailable", message: "this verifier has no collateral source" } };
      try {
        const { collateral: fetched, sources, alternatives = [] } = await collateral.forNeeds(needs);
        return { ...answer, collateral: fetched, sources, alternatives };
      } catch (error) {
        const failed = stillUnavailable({ error: { code: "verifier_unavailable", message: "the collateral could not be fetched" } }, error);
        return { ...answer, error: { ...failed.error, message: failed.error.collateral_error.message } };
      }
    },

    /** Every provider: the engine's own, then the ones this verifier was built with. Throws if those are not valid. */
    providers() {
      return (engine ?? pool).providers(hostNow());
    },

    /** The engine's name and version. */
    async engineInfo() {
      if (engine) return engine.version().engine;
      // A pool does not expose its engine's version; every verdict names it.
      return (await pool.verify({ provider: "custom", evidence: {} }, hostNow())).engine;
    },

    /** Whether verdicts are reached under roots other than the vendors'. */
    customAnchors: fixed.anchors !== undefined,

    stats() {
      return collateral?.stats?.() ?? {};
    },
  };
}
