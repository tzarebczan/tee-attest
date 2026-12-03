# @tzarebczan/tee-attest (TypeScript: Node and browser)

The reference implementation. Same API in Node (≥22.18) and browsers; Node-only extras
(TLS observation and pinning, file pins) are in `@tzarebczan/tee-attest/node`.

```sh
pnpm add github:tzarebczan/tee-attest#path:/js   # private repo: needs GitHub access
```

## Quick start (Node)

```ts
import OpenAI from "openai";
import { Attestor, createAttestedFetch, defaultVerifiers, formatAttestation, near } from "@tzarebczan/tee-attest";
import { filePins, tlsSpki } from "@tzarebczan/tee-attest/node";

const attestor = new Attestor({
  verifiers: defaultVerifiers({ tlsSpki }),        // Intel DCAP + NVIDIA NRAS, checked locally
  measurements: { pins: filePins(".tee-pins.json") },
  onReceipt: (r) => audit.write(r),                // every attestation and reply check
});
const provider = near({ apiKey: process.env.NEAR_API_KEY });

const fetch = createAttestedFetch({
  attestor,
  provider,
  attest: { ttlMs: 10 * 60_000 },   // or "per-call": a fresh nonce before every request
  signatures: "await",              // hold each reply until the enclave's signature checks out
});

const client = new OpenAI({ baseURL: provider.baseUrl, apiKey: "unused", fetch });
const reply = await client.chat.completions.create({ model: "Qwen/Qwen3.8-27B", messages: [{ role: "user", content: "hi" }] });
console.log(fetch.last); // { binding: "exact", signer: "0x…", requestHash, responseHash, … }
```

Only check, without sending anything:

```ts
const attestation = await attestor.attest(provider, "Qwen/Qwen3.8-27B");
console.log(formatAttestation(attestation, true));
```

## In a browser

Intel's PCS and NVIDIA's NRAS send no CORS headers, and the API key must not ship in the
page. Run the provided relay on your own origin; it is not trusted (everything it returns
is signed by Intel or NVIDIA and checked in the page) and only forwards fixed paths.

```ts
// server (Cloudflare Worker, Deno, Bun, Node):
import { attestationProxy } from "@tzarebczan/tee-attest";
const relay = attestationProxy({ prefix: "/attestation" });
export default { fetch: async (req) => (await relay(req)) ?? forwardToProvider(req) };

// page:
const attestor = new Attestor({
  verifiers: defaultVerifiers({
    dcap: { pccsUrl: `${location.origin}/attestation/intel` },
    nras: { url: `${location.origin}/attestation/nvidia/attest`, jwksUrl: `${location.origin}/attestation/nvidia/jwks` },
  }),
  measurements: { pins: storagePins(localStorage) },
});
const provider = near({ baseUrl: `${location.origin}/near/v1` }); // your proxy adds the key, passes bytes unchanged
const fetch = createAttestedFetch({ attestor, provider });         // e2ee: the proxy sees only sealed fields
```

The `tls-pinned-gateway` wire is not available in a page (it cannot see the TLS key);
`e2ee` makes that not matter for the prompt.

## API

| | |
|---|---|
| `new Attestor({ verifiers, policy, measurements, fetch, onReceipt })` | `attest(provider, model)`, `attestCached(provider, model, ttlMs)`, `invalidate()` |
| `policy` | `allowedTcbStatuses` (`["UpToDate"]`), `requireGpu` (true), `optionalChecks` ([]) |
| `measurements` | `allow: [{ mrTd?, composeHash?, osImageHash? }]`, `pins: PinStore \| false`, `acceptNew`, `decide(…)` |
| `createAttestedFetch({ attestor, provider, wire, attest, signatures, require, onUnverified, pinnedFetch, fetch })` | returns a `fetch` with `.settle()`, `.stats`, `.last`, `.attestation` |
| `defaultVerifiers({ dcap: { pccsUrl, collateralTtlMs }, nras: { url, jwksUrl }, tlsSpki })` | |
| `near(opts)`, `venice(opts)` | providers; `{ apiKey?, baseUrl? }` |
| `memoryPins()`, `storagePins(localStorage)`, `filePins(path)` (node) | pin stores |
| `pinnedFetchFactory()` (node, needs `undici`) | for `wire: "tls-pinned-gateway"` |
| `attestationProxy({ prefix })` | the relay for pages |
| `TeeError` (`.code`, `.retryable`), `AttestationRejected` (`.failures`, `.report`) | errors, codes in `spec/SPEC.md` §11 |

## Adding a provider

Implement `Provider` (`src/providers/types.ts`): `fetchEvidence(model, nonce, fetch)` returns
dstack reports; `signatureUrl`, `signedText`, `bytesPreserved`; for e2ee, an `E2eeCodec`
(`dstackV1` or `nearaiV3`, or a new one in `src/e2ee.ts`) and the header names. The checks,
pinning, caching, signature logic and transport are shared. See `src/providers/venice.ts`
(30 lines).

## Tests

```sh
pnpm test                                    # unit + vectors (offline)
node --env-file=.env e2e/live.ts             # live: real providers, Intel PCS, NVIDIA NRAS
node --env-file=.env e2e/browser.ts          # live, in Chromium (CHROMIUM=/path/to/chromium)
node --env-file=.env e2e/record-vectors.ts --live   # refresh spec/vectors
```
