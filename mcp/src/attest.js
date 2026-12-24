// verify_provider's live check, done by the Attestor of @tzarebczan/tee-attest: it fetches
// the provider's evidence with a fresh nonce and verifies the Intel TDX quote, the NVIDIA GPU
// evidence and the bindings itself, under the vendors' own roots.
//
// Node only: it reads the TLS key a gateway presents.

import { createCollateralSource, createMemoryStore } from "@tzarebczan/tee-attest-router";

/**
 * @param {{ pins?: string, fetch?: typeof globalThis.fetch }} [options] `pins`: a file that
 *   keeps the measurements seen on first use, so a change is noticed after a restart too.
 *   Without it they are kept in memory, for as long as this server runs.
 * @returns {(call: { provider: string, model: string, apiKey: string, signal?: AbortSignal }) => Promise<import("@tzarebczan/tee-attest").Attestation>}
 */
export function createLiveAttest(options = {}) {
  let loading;
  async function load() {
    const [library, node] = await Promise.all([import("@tzarebczan/tee-attest"), import("@tzarebczan/tee-attest/node")]);
    const pins = options.pins ? node.filePins(options.pins) : library.memoryPins();
    return { library, node, pins, store: createMemoryStore() };
  }
  return async function attest({ provider, model, apiKey, signal }) {
    const { library, node, pins, store } = await (loading ??= load());
    const target = provider === "near" ? library.near({ apiKey }) : provider === "venice" ? library.venice({ apiKey }) : undefined;
    if (!target) throw new library.TeeError("unsupported_request", "not a provider with a live check");

    // Keep the pin lock and cached collateral across calls. A cancelled call must
    // only abort its own network requests, including PCS, NRAS and the TLS probe.
    const vendorFetch = (input, init) => {
      if (!signal) return fetch(input, init);
      signal.throwIfAborted();
      return fetch(input, { ...init, signal: init?.signal ? AbortSignal.any([signal, init.signal]) : signal });
    };
    // dcap-qvl's built-in downloader has no signal option. Use the router's loader
    // for the same signed PCS documents and leave verification to DCAP.
    const source = createCollateralSource({ fetch: vendorFetch, store });
    const getCollateral = async (quote) => {
      const info = await library.universal.inspect({ provider: "custom", evidence: { tdx: { quote } } });
      if (info.error) throw new library.TeeError(info.error.code, info.error.message);
      try {
        return (await source.forNeeds(info.needs)).collateral.tdx;
      } catch (cause) {
        throw new library.TeeError("verifier_unavailable", "Intel collateral fetch failed", { retryable: true, cause });
      }
    };
    const attestor = new library.Attestor({
      verifiers: library.defaultVerifiers({
        tlsSpki: (host) => node.tlsSpki(host, 443, signal),
        nras: { fetch: vendorFetch },
        dcap: { getCollateral },
      }),
      fetch: options.fetch,
      measurements: { pins },
    });
    return attestor.attest(target, model, { signal });
  };
}
