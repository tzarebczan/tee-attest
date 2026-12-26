# @tzarebczan/tee-attest-router

Verify Intel TDX, AMD SEV-SNP and AWS Nitro attestation over HTTP. One Web-standard fetch
handler, for Node and Cloudflare Workers, around the [WebAssembly engine](../wasm/README.md):
it fetches and caches the vendor collateral the engine asks for, and can sign a receipt for a
verdict.

The contract is [spec/UNIVERSAL.md](../spec/UNIVERSAL.md) (§10.5, §10.6). Not published to npm
yet.

```bash
pnpm install
node bin/serve.mjs                       # http://127.0.0.1:8787
curl -s http://127.0.0.1:8787/v1/verify -H 'content-type: application/json' \
  -d '{"request": {"provider": "gcp-cvm", "evidence": {"snp": {"report": "…"}},
       "expect": {"report_data": "…"}, "policy": {"measurements": "any"}}}'
```

The answer is `{ "verdict": { … }, "collateral": "fetched" }`. Read `verdict.ok`.

## What a request can and cannot say

A request carries evidence, what the caller expects it to be bound to, and a policy. It cannot
carry the time, a trust anchor or a provider registration: those are the operator's, set when
the router is built. A body with `host`, `now`, `anchors` or `providers` is answered with 400,
and the engine's own request schema is closed as well.

For POST, the engine derives vendor URLs from the evidence. Only the raw GET accepts a URL.
Both use HTTPS and refuse redirects.

## Routes

| Route | Does |
|---|---|
| `POST /v1/verify` | `{ request, receipt?: true }` → `{ verdict, collateral, receipt? }`. Collateral the request lacks is fetched and the evidence judged again |
| `POST /v1/collateral` | `{ request: { provider, evidence } }` → `{ hardware, needs, collateral, sources, alternatives }`: what that evidence needs, fetched, so a page can verify locally. Verifies nothing |
| `GET /v1/collateral?url=<encoded-vendor-url>` | Original vendor bytes, safe content type and Intel issuer-chain headers for local verification |
| `GET /v1/providers` | `{ providers }`: the engine's registry, then the operator's own |
| `GET /v1/keys` | `{ keys }`: the receipt keys as a JWKS (empty when receipts are off) |
| `GET /v1/stats` | `{ collateral: { hits, misses, coalesced, rate_limited, … }, verdicts: { ok, … } }` |
| `GET /healthz` | `{ ok: true, engine }` |

`collateral` in the answer of `/v1/verify` says where the collateral the verdict rests on came
from: `"request"` (the caller's own), `"fetched"` (a vendor was asked during this call),
`"cache"`, or `"none"` (none was needed, or none could be had).

| Status | When |
|---|---|
| 200 | a verdict, including a rejection: read `verdict.ok` |
| 400 | the body is not a JSON object, has a field this path does not take, nests deeper than 64 levels, or asks for a receipt the router cannot sign |
| 404, 405 | no such path; the wrong method (`Allow` says which) |
| 413 | the body is larger than `maxBodyBytes` (2 MiB) |
| 503 | `verifier_unavailable`: the collateral could not be had. `Retry-After` says when to come back |
| 500 | the router failed. The answer says nothing about why |

Errors are `{ "error": { "code", "message" } }`. No answer repeats the request body, and none
carries a stack trace. Only fresh raw collateral is publicly cacheable.

A caller that sends its own collateral for a hardware kind gets a verdict on that collateral:
the router does not complete or replace it.

A content-addressed workload (spec §8.3) goes in the same request, for `browser-tee` or any
provider with `"binding": "workload/v1"`:

```jsonc
{ "receipt": true,
  "request": {
    "provider": "browser-tee",
    "evidence": { "snp": { "report": "…", "certs": ["…"] }, "workload_digest": "…" },   // the digest the guest answered with
    "expect": { "tls_exporter": "…", "nonce": "…", "public_key": "…", "workload_digest": "…" },
    "policy": { "measurements": { "allow": [{ "measurement": "…" }] },
                "workload_manifest": { "schema": "workload/v1", "baseDigest": "…", "layers": [{ "name": "…", "sha256": "…" }] } } } }
```

The receipt's `workload_digest` is the verified one, and `null` in any other receipt.

## Raw collateral

```js
const url = "https://kdsintf.amd.com/vcek/v1/Milan/crl";
const response = await fetch(`https://attest.jiggytom.com/v1/collateral?${new URLSearchParams({ url })}`);
if (!response.ok) throw new Error(`collateral HTTP ${response.status}`);
const bytes = await response.arrayBuffer();
```

Supply exactly one `url`. The router accepts only these HTTPS targets and their endpoint-specific
query fields. Credentials, ports, fragments, traversal, unknown or repeated parameters and all
other targets return 400 before any vendor request.

- `kdsintf.amd.com/vcek/v1/{Milan,Genoa,Bergamo,Siena,Turin}/` followed by `cert_chain`, `crl`
  or a 16–128 digit hex chip ID with SPL values (0–255) from `fmcSPL`, `blSPL`, `teeSPL`,
  `snpSPL` and `ucodeSPL`.
- `kdsintf.amd.com/vlek/v1/{Milan,Genoa,Bergamo,Siena,Turin}/` followed by `cert_chain` or
  `crl`. AMD publishes no VLEK certificate, so no other `vlek` path is accepted.
- `api.trustedservices.intel.com/{sgx,tdx}/certification/v4/` for `tcb`, `qe/identity`,
  `tdqe/identity` and, for SGX only, `pckcrl` and `pckcert`.
- `certificates.trustedservices.intel.com` for the [listed SGX root and PCK CA files](src/raw.js).

GET lowercases Intel hex query values and AMD chip IDs before lookup and fetch.
It checks size (512 KiB maximum) and format on fetch and cache read. Verify signatures, validity and roots
locally. Malformed upstream responses return 502. Raw entries use separate keys in the same
store and share POST's host limits and stats. AMD certificates stay fresh for 24 hours, AMD
CRLs for 5 minutes and Intel answers for up to an hour. On 429, cooldown or 5xx, the router
can serve them with `no-store` for another 7 days, 1 hour or 24 hours respectively. Intel JSON
never outlives its stated `nextUpdate`. Without a fallback, cooldown returns 503 with `Retry-After`.

## The collateral cache

```js
import { createCollateralSource, createMemoryStore } from "@tzarebczan/tee-attest-router";

const collateral = createCollateralSource({
  fetch,                                    // required; called as fetch(url, init)
  store: createMemoryStore(),               // { get(key), set(key, value, ttlSeconds) }; values are strings
  now: () => Math.floor(Date.now() / 1000),
  ttl: { amd: 30 * 86400, intel: 3600, negative: 60 },
  limits: { perHost: 2, cooldownSeconds: 30, maxCooldownSeconds: 600, timeoutMs: 15000, maxResponseBytes: 1 << 20, maxQueue: 256 },
});
const { collateral: fetched, sources } = await collateral.forNeeds(verdict.error.needs);
```

- **Cached by URL.** For POST, AMD certificates never change for a given URL and are kept for 30 days.
  Intel's answers are kept for up to an hour. For TCB info and QE identity JSON, the cache
  also stops at `nextUpdate`. Binary CRLs use the hourly TTL. The engine checks expiry on
  every verification, including cache hits. A 404 is remembered for a minute.
- **One upstream request per URL.** Concurrent callers share the cache lookup, any refresh
  and the cache write. A stalled cache read or write times out within one second.
- **Host cooldowns.** A vendor's 429 or any 5xx response pauses requests to that host for
  its `Retry-After` interval (default 30 s, capped at 10 min). Overlapping pauses keep the
  latest deadline. During the pause, requests without a usable cache entry fail with
  `CollateralError` code `rate_limited` and `retryAfterSeconds`.
- **At most two requests at a time per host**, and a bounded queue behind them.
- **The cache needs no trust.** Collateral is evidence: the engine checks every certificate,
  CRL and signed document against its pinned roots on every call. A poisoned cache entry can
  make genuine evidence fail; it cannot make bad evidence pass. The tests poison the store
  and show both.

What the cache cannot give: freshness beyond what the vendor signed. A cache or a relay can
serve an older answer that is still inside its signed validity.

The cache, the single flight and the limits live in the memory of one process or one Worker
isolate. Give `store` something shared (the Worker entry takes a KV namespace) to keep the
cache across isolates; the limits stay per isolate.

`forNeeds` also returns `alternatives`: when an SEV-SNP report does not say which processor
family made it and its VCEK came with the evidence, the certificate chains of the other
families, which the verifier tries in turn. `stats()` gives the counters of `/v1/stats`.

## Signed receipts

```js
import { generateReceiptKey, signReceipt, verifyReceipt } from "@tzarebczan/tee-attest-router";

const key = await generateReceiptKey();                    // Ed25519; key.privateJwk is the secret
const jws = await signReceipt({ verdict, request, verifiedAt }, key, { issuer: "https://router.example" });
const payload = await verifyReceipt(jws, key.publicJwk, { request });   // or a JWKS from /v1/keys
```

With a key configured, `POST /v1/verify` with `"receipt": true` adds a compact JWS (EdDSA,
`typ` `tee-attest-receipt+jws`, `kid` the RFC 7638 thumbprint) over:

`iss`, `iat`, `engine`, `provider`, `hardware`, `binding`, `trust_anchors`, `ok`, `result`,
`checks` (name and outcome), `measurements`, `workload_digest`, `expect`, `evidence_sha256`, `request_sha256`,
`verified_at`.

Passing SEV-SNP VLEK receipts also carry `csp_id`, the provider ID from the authenticated
leaf certificate. It identifies the signer only. If placement relies on it, compare the signed
value to a reviewed pin and refuse a missing field. See [AWS browser evidence](../spec/UNIVERSAL.md#85-browser-tee-on-aws).

Read this before relying on one:

- **A receipt is the router's statement, not proof.** Relying on a receipt means trusting
  whoever runs that router and holds its key. To trust nobody, verify the evidence yourself
  with the engine.
- **A verdict that is not ok is signed too**, and its receipt says `ok: false`. A valid
  signature says only that the router said this. Read `ok` and `trust_anchors`.
- **The policy is not in the payload**, only inside `request_sha256` (SHA-256 of the request
  as canonical JSON: sorted keys, no whitespace). Give `verifyReceipt` the request you sent
  and it checks that hash; without it, a receipt does not show which policy was applied.
- `verifyReceipt` accepts only `alg: EdDSA`, picks the key by `kid` from the keys you give
  it (never from the receipt), refuses a receipt older than `maxAgeSeconds` (default 600) or
  dated more than a minute ahead, and throws `ReceiptError` otherwise.

## Running it

**Node** (24, or 22.18 and later):

```bash
node bin/serve.mjs --port 8787 --host 127.0.0.1 --pool 4
TEE_ATTEST_GENERATE_KEY=1 node bin/serve.mjs        # prints a new receipt key (keep it secret)
```

| Variable (flag) | Meaning |
|---|---|
| `PORT` (`--port`), `HOST` (`--host`) | where to listen. Default `127.0.0.1:8787` |
| `TEE_ATTEST_POOL` (`--pool`) | worker threads that verify. Default up to 4; 0 verifies on the main thread |
| `TEE_ATTEST_ALLOW_ORIGIN` (`--allow-origin`) | the `access-control-allow-origin` to send. Default `*` |
| `TEE_ATTEST_RECEIPT_KEY` | a private Ed25519 JWK as JSON; with it receipts are signed |
| `TEE_ATTEST_RECEIPT_ISSUER` (`--issuer`) | the `iss` of receipts |
| `TEE_ATTEST_ANCHORS` | JSON: roots in place of the vendors' (tests, a private PKI). Every verdict under them says `trust_anchors: "custom"` |
| `TEE_ATTEST_PROVIDERS` | JSON: a list of provider descriptors to register (spec §9.3) |

In your own server: `createRouter(options).fetch` is `(Request) => Promise<Response>`, and
`listen(handler, { port, host })` from `@tzarebczan/tee-attest-router/node` serves any such
handler with `node:http`.

```js
import { compile, Engine, VerifierPool } from "@tzarebczan/tee-attest-wasm";
import { createCollateralSource, createRouter } from "@tzarebczan/tee-attest-router";

const module = await compile();
const router = createRouter({
  engine: Engine.fromModule(module),
  pool: await VerifierPool.create({ source: module }),
  collateral: createCollateralSource({ fetch }),      // leave out and the router never fetches
  host: { anchors, providers },                        // optional; never `now`
  receipts: key,                                       // optional
});
```

**Cloudflare Workers**: `worker.js` is the entry. Copy `wrangler.toml.example` to
`wrangler.toml` and deploy. Bindings: `RECEIPT_KEY` (a secret), `RECEIPT_ISSUER`,
`ALLOW_ORIGIN`, `ANCHORS`, `PROVIDERS`, and optionally a KV namespace `COLLATERAL` for the
cache. `src/` uses Web APIs only; Node's are confined to `bin/` and the tests.

The router has no authentication and no request rate limit of its own. Put it behind
whatever your deployment uses for both before exposing it.

## Tests

```bash
pnpm check                       # node --test, one file at a time
TEE_ATTEST_LIVE=1 pnpm test      # also verifies genuine evidence against the real Intel and AMD services
```

The tests run every shared vector over HTTP, serve the vendors from recorded fixtures, and
run `worker.js` under the real Workers runtime (workerd, through Miniflare; that one test file
needs Node 22.19 or later). The live test is the only one that uses the network.

## Not done

- The engine does not check AMD's revocation list for the ASK/ASVK. Raw GET can supply the VCEK CRL.
- A VLEK certificate cannot be fetched (AMD does not publish it): send it with the evidence.
- `HEAD` is not offered, and the content type of a POST body is not checked.
