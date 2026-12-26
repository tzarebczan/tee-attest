# @tzarebczan/tee-attest (TypeScript: Node and browser)

The reference implementation. Same API in Node (≥22.18) and browsers; Node-only extras
(TLS observation and pinning, file pins) are in `@tzarebczan/tee-attest/node`.

## Install

From GitHub, pinned to a commit you reviewed:

```sh
pnpm add 'github:tzarebczan/tee-attest#<commit>&path:/js' openai
```

Built JavaScript (`dist/`) is committed, so no build step runs on install and plain Node
can import it (Node does not strip types inside `node_modules`). `pnpm check` fails if
`dist/` is stale.

## Quick start (Node)

```ts
import OpenAI from "openai";
import { Attestor, createAttestedFetch, defaultVerifiers, formatAttestation, near, teeErrorOf } from "@tzarebczan/tee-attest";
import { filePins, tlsSpki } from "@tzarebczan/tee-attest/node";

const apiKey = process.env.NEAR_API_KEY;
if (!apiKey) throw new Error("Set NEAR_API_KEY");

const attestor = new Attestor({
  verifiers: defaultVerifiers({ tlsSpki }),             // Intel DCAP + NVIDIA NRAS, checked here
  measurements: { pins: filePins(".tee-pins.json") },   // survives restarts; in-memory pins do not
  onReceipt: (r) => console.error(JSON.stringify(r)),   // every attestation and reply check
});
const provider = near({ apiKey });

const fetch = createAttestedFetch({
  attestor,
  provider,
  attest: { ttlMs: 10 * 60_000 },   // the default: reuse a passing attestation for 10 minutes;
                                    // "per-call" makes a fresh nonce before every request
  signatures: "await",              // hold each reply until the enclave's signature checks out
  require: "exact",                 // the default: the signature must cover our exact bytes
});

// maxRetries: 0: a signature failure happens after inference ran; never let the SDK resend.
const client = new OpenAI({ baseURL: provider.baseUrl, apiKey, fetch, maxRetries: 0 });
try {
  const reply = await client.chat.completions.create({ model: "Qwen/Qwen3.8-27B", messages: [{ role: "user", content: "hi" }] });
  console.log(reply.choices[0]?.message.content, fetch.last?.binding); // "exact"
} catch (error) {
  const tee = teeErrorOf(error); // the SDK wraps errors; this finds ours in the cause chain
  if (tee) console.error(tee.code, tee.retryable, tee.message);
  throw error;
}
```

`fetch.last` is diagnostic: with concurrent calls it holds whichever reply was checked
last. Use `onReceipt` to log every check.

Only check, without sending anything:

```ts
const attestation = await attestor.attest(provider, "Qwen/Qwen3.8-27B");
console.log(formatAttestation(attestation, true));
```

## In a browser

Intel's PCS and NVIDIA's NRAS send no CORS headers, and the API key must not ship in the
page. Run the provided relay on your own origin. It is not trusted: Intel's collateral is
signed by Intel and NVIDIA's verdicts by NVIDIA. NVIDIA's key set, reached through the relay,
is not covered by TLS to NVIDIA, so the page accepts a key only when its certificate chains
to a pinned NVIDIA intermediate (SPEC §4).

```ts
// server.ts (Cloudflare Worker, Deno, Bun):
import { attestationProxy } from "@tzarebczan/tee-attest";

const relay = attestationProxy({ prefix: "/attestation" });
const NEAR = "https://cloud-api.near.ai/v1";

export default {
  async fetch(request: Request, env: { NEAR_API_KEY: string }): Promise<Response> {
    const relayed = await relay(request);
    if (relayed) return relayed;
    const url = new URL(request.url);
    // Forward only what the page needs, adding the key; pass bytes through unchanged.
    const allowed = ["/near/v1/chat/completions", "/near/v1/attestation/report"];
    if (!allowed.includes(url.pathname) && !url.pathname.startsWith("/near/v1/signature/")) return new Response("not found", { status: 404 });
    // Authenticate your own users here before spending your key.
    const headers = new Headers(request.headers);
    headers.set("authorization", `Bearer ${env.NEAR_API_KEY}`);
    return fetch(`${NEAR}${url.pathname.slice("/near/v1".length)}${url.search}`, { method: request.method, headers, body: request.body, redirect: "manual" });
  },
};
```

```ts
// page.ts
import { Attestor, createAttestedFetch, defaultVerifiers, near, storagePins } from "@tzarebczan/tee-attest";

const attestor = new Attestor({
  verifiers: defaultVerifiers({
    dcap: { pccsUrl: `${location.origin}/attestation/intel` },
    nras: { url: `${location.origin}/attestation/nvidia/attest`, jwksUrl: `${location.origin}/attestation/nvidia/jwks` },
  }),
  measurements: { pins: storagePins(localStorage) },
});
const provider = near({ baseUrl: `${location.origin}/near/v1` });
const fetch = createAttestedFetch({ attestor, provider }); // e2ee: the relay sees only sealed fields
```

The `tls-pinned-gateway` wire is not available in a page (it cannot see the TLS key);
`e2ee` makes that not matter for the prompt.

## Behaviour worth knowing

- E2EE replies are read whole, opened and checked before anything is handed over, so a
  "streaming" call returns buffered SSE; in `await` mode the first event arrives after the
  signature check (signature polling waits up to 32.5 s by default; `signatureWaits`).
- Requests are checked against an allowlist before anything is sent (SPEC §8.2, §8.3): a
  field the wire would carry readable, such as a `json_schema` response format, is refused
  with `unsupported_request` naming the field.
- Tools: use NEAR (`nearai-v3`, sealed field by field). On Venice the JS package moves tools
  into sealed text and supports `tool_choice` `"auto"`/`"none"` only.
- Venice cannot bind the reply key (SPEC §13): a relay could read the answer.

## API

| | |
|---|---|
| `new Attestor({ verifiers, policy, measurements, fetch, onReceipt })` | `attest(provider, model, { signal })` (options optional), `attestCached(provider, model, ttlMs)`, `invalidate()` |
| `policy` | `allowedTcbStatuses` (`["UpToDate"]`), `requireGpu` (true), `optionalChecks` ([]; only `tcb`, `rtmr3`, `compose`, `gpu` may be listed) |
| `measurements` | `allow: [{ mrTd?, composeHash?, osImageHash? }]`, `pins: PinStore \| false`, `acceptNew`, `decide(…)` |
| `createAttestedFetch({ attestor, provider, wire, attest, signatures, require, onUnverified, pinnedFetch, fetch, signatureWaits, backgroundDeadlineMs })` | returns a `fetch` with `.settle()`, `.stats`, `.last`, `.attestation`; options are validated when built |
| `defaultVerifiers({ dcap: { pccsUrl, collateralTtlMs }, nras: { url, jwksUrl, pinnedIntermediates }, tlsSpki })` | |
| `near(opts)`, `venice(opts)` | providers; `{ apiKey?, baseUrl? }` |
| `memoryPins()`, `storagePins(localStorage)`, `filePins(path)` (node) | pin stores |
| `pinnedFetchFactory()` (node, needs `undici`) | for `wire: "tls-pinned-gateway"` |
| `attestationProxy({ prefix })` | the relay for pages |
| `TeeError` (`.code`, `.retryable`), `AttestationRejected` (`.failures`, `.report`), `isTeeError`, `teeErrorOf` | codes in `spec/SPEC.md` §11 |

What to do with an error code: `verifier_unavailable`, `evidence_unavailable` (retryable)
and `network_error` with `retryable: true` can be retried later; `measurements_changed`
means the deployment changed: review it, then attest once with `acceptNew: true`;
`attestation_rejected`, `signature_mismatch`, `reply_unsealed`, `e2ee_failed` and a
`TLS_PIN_MISMATCH` must not be retried blindly; `transport_stopped` means a background
check failed: build a new fetch after investigating. HTTP 401/403/402 come back as plain
responses (bad key, no access, no credit).

Pass an optional `AbortSignal` to a fresh `attest` call to cancel provider evidence fetches
and prevent a pending measurement decision from committing pins. A commit that has already
started cannot be rolled back. Cached calls continue to share their own attestation.

## Universal engine

`@tzarebczan/tee-attest/universal` exports asynchronous `verify(request, host?)` and
`inspect(request, host?)` for hardware evidence, including `browser-tee`. See
[UNIVERSAL §8](../spec/UNIVERSAL.md) for workload, TDX UKI and TPM policy. `inspect` never verifies.

With `evidence.tpm` or `policy.tpm`, the complete call goes to the Rust engine embedded in
`embedded/tpm.js`. No separate WASM package, URL or loader is needed. If a browser policy
blocks WebAssembly, these calls fail with `verifier_unavailable`; other calls stay in JS.
Rebuild this chunk after changing `wasm/pkg/` or `wasm/js/abi.js` with `node js/build-tpm.mjs`
from the repository root. `pnpm check` checks the committed chunk against those inputs.

Set `policy.tpm.required: true` to require a quote. `ak_spki_sha256` or `root_ca_pem` also
requires a quote. Use one trust selector at most. Check for a passing `tpm` check and `facts.tpm.verified` before
relying on measured boot. With `expected_pcr4_boot_digest`, you must pin `policy.tpm.pcrs["4"]`
to a reviewed final value: replay authenticates only the PCRs actually quoted.

## Adding a provider

Implement `Provider` (`src/providers/types.ts`): `fetchEvidence(model, nonce, fetch)` returns
dstack reports; `signatureUrl`, `signedText`, `bytesPreserved`; for e2ee, an `E2eeCodec`
(`dstackV1` or `nearaiV3`, or a new one in `src/e2ee.ts`) and the header names. The checks,
pinning, caching, signature logic and transport are shared. See `src/providers/venice.ts`.

## Tests

```sh
pnpm test                                    # unit + vectors (offline)
node --env-file=.env e2e/live.ts             # live: real providers, Intel PCS, NVIDIA NRAS
node --env-file=.env e2e/browser.ts          # live, in Chromium (CHROMIUM=/path/to/chromium)
node --env-file=.env e2e/record-vectors.ts --live   # refresh spec/vectors
```
