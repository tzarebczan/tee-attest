// verify_provider's live check, done by the Attestor of @tzarebczan/tee-attest: it fetches
// the provider's evidence with a fresh nonce and verifies the Intel TDX quote, the NVIDIA GPU
// evidence and the bindings itself, under the vendors' own roots.
//
// Node only: it reads the TLS key a gateway presents.

/**
 * @param {{ pins?: string, fetch?: typeof globalThis.fetch }} [options] `pins`: a file that
 *   keeps the measurements seen on first use, so a change is noticed after a restart too.
 *   Without it they are kept in memory, for as long as this server runs.
 * @returns {(call: { provider: string, model: string, apiKey: string }) => Promise<import("@tzarebczan/tee-attest").Attestation>}
 */
export function createLiveAttest(options = {}) {
  let loading;
  async function load() {
    const [library, node] = await Promise.all([import("@tzarebczan/tee-attest"), import("@tzarebczan/tee-attest/node")]);
    // One Attestor for the life of the server: its pins are what "pinned on first use" means.
    const attestor = new library.Attestor({
      verifiers: library.defaultVerifiers({ tlsSpki: node.tlsSpki }),
      ...(options.fetch ? { fetch: options.fetch } : {}),
      ...(options.pins ? { measurements: { pins: node.filePins(options.pins) } } : {}),
    });
    return { library, attestor };
  }
  return async function attest({ provider, model, apiKey }) {
    const { library, attestor } = await (loading ??= load());
    const target = provider === "near" ? library.near({ apiKey }) : provider === "venice" ? library.venice({ apiKey }) : undefined;
    if (!target) throw new library.TeeError("unsupported_request", "not a provider with a live check");
    return attestor.attest(target, model);
  };
}
