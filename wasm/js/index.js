// @tzarebczan/tee-attest-wasm: the universal attestation engine as WebAssembly (UNIVERSAL §10).
//
//   const engine = await Engine.load();
//   const verdict = engine.verify({ provider: "aws-nitro", evidence: { document }, expect: { nonce }, policy });
//   if (!verdict.ok) throw new Error(verdict.result);
//
// The engine never fetches. When a verdict's result is "verifier_unavailable", its
// error.needs lists what to fetch from Intel or AMD; pass it back as request.collateral,
// or send the request to a router (router/), which does that and caches it.

export { compile, Engine, EngineError, hostAt, refusal, unavailable } from "./engine.js";
export { VerifierPool } from "./pool.js";

/** `EXPORTER-Channel-Binding` (RFC 9266): the exporter label of the `channel/v1` binding. */
export const CHANNEL_BINDING_LABEL = "EXPORTER-Channel-Binding";
export const CHANNEL_BINDING_LENGTH = 32;
