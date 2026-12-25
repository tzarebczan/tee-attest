# @tzarebczan/tee-attest-wasm

Verify Intel TDX, AMD SEV-SNP and AWS Nitro attestation, from any provider, in a browser, a
Cloudflare Worker, Node, Deno or Bun. This is the tee-attest engine (`rust/core`) built as one
WebAssembly module, with a small JavaScript wrapper and a worker pool for batches.

The contract is [spec/UNIVERSAL.md](../spec/UNIVERSAL.md). Not published to npm yet.

```js
import { Engine } from "@tzarebczan/tee-attest-wasm";

const engine = await Engine.load();
const verdict = engine.verify({
  provider: "aws-nitro",
  evidence: { document: `base64:${attestationDocumentBase64}` },
  expect: { nonce: myNonceHex, public_key: enclaveKeyHex },
  policy: { measurements: { allow: [{ pcr0, pcr1, pcr2 }] } },
});
if (!verdict.ok) throw new Error(`not verified: ${verdict.result}`);
```

`verdict.checks` lists every check with its outcome. `ok` is true only when every check that
is not optional passed. Bad evidence never throws: it is a verdict.

The JavaScript port also embeds `pkg/tee_attest.wasm` and `js/abi.js` for TPM calls. After
changing either input, run `node js/build-tpm.mjs` from the repository root with the JavaScript
package's dev dependencies installed, and commit `js/embedded/tpm.js` with the change.

## What the module can and cannot do

The module has **no imports**. It cannot open a connection, read a clock, draw randomness or
touch a file, whatever host runs it. It computes on the bytes it is handed and answers. The
tests fail if an import ever appears, and `Engine` refuses to load a module that has one.

Two things follow:

- **The time comes from you.** `verify(request, host)` takes `host.now` (Unix seconds); the
  wrapper defaults it to the machine's clock. A request cannot set it.
- **The engine never fetches.** TDX quotes need Intel's collateral, and SEV-SNP reports need
  AMD's certificates unless they came with the evidence. When something is missing the result
  is `verifier_unavailable` and `verdict.error.needs` lists the exact vendor URLs. Fetch them
  and call again with `request.collateral`, or send the request to a
  [router](../router/README.md), which fetches, caches and verifies. Collateral is signed by
  the vendor and checked against pinned roots on every call, so it does not matter who
  fetched or cached it.

## Many at once

```js
import { VerifierPool } from "@tzarebczan/tee-attest-wasm";

const pool = await VerifierPool.create();            // up to 8 workers
const verdicts = await pool.verifyBatch(requests.map((request) => ({ request })));
await pool.close();
```

| Mode | Where | How |
|---|---|---|
| `workers` | every browser and runtime with workers; needs no special headers | each call is posted to a free worker |
| `shared` | where `SharedArrayBuffer` can be used: Node always, a page only when it is cross-origin isolated (COOP and COEP headers) | a batch's inputs are laid out once in shared memory and the workers claim them with `Atomics` |
| `inline` | Cloudflare Workers, or `size: 0` | no workers; the calls run on the calling thread |

`mode: "auto"` (the default) picks `shared` where it can be used and `workers` otherwise.
Results come back in input order. A worker that dies or an engine that traps never gives a
passing verdict: its items come back `verifier_unavailable`.

In a browser the workers load `./worker.js` as a module worker. With a bundler that does not
follow `new URL("./worker.js", import.meta.url)`, pass `workerUrl`.

## Cloudflare Workers

```js
import { engine } from "@tzarebczan/tee-attest-wasm/workerd";

export default {
  async fetch(request) {
    const verdict = engine.verify(await request.json());
    return Response.json(verdict);
  },
};
```

A Worker cannot compile WebAssembly from bytes at run time, so this entry imports the module.
Wrangler needs a rule that treats `**/*.wasm` as `CompiledWasm`
(see [router/wrangler.toml.example](../router/wrangler.toml.example)).

## Size and speed

Measured with `node bench.mjs` on a 32-core x86-64 machine that was busy with other work
(load average near 100), Node 24. Treat the numbers as rough.

| | |
|---|---|
| `pkg/tee_attest.wasm` | see `pkg/BUILD.json` for the exact bytes, gzip and brotli sizes and the SHA-256 |
| Load and instantiate | about 25 ms |
| One SEV-SNP verification (three RSA-4096 PSS signatures and one P-384) | about 7 to 9 ms |
| One TDX verification (DCAP v4 quote with Intel's collateral) | about 9 to 15 ms |
| One Nitro verification (five certificates and the COSE signature, all P-384) | about 20 to 25 ms |

The release profile optimises for size (`opt-level = "s"`). Built for speed (`opt-level = 3`)
the module is about 40% larger and the Nitro path about 20% faster; the other two do not
change measurably.

## The raw interface

For hosts other than JavaScript (`wasmtime`, `wazero`, …) the module is three functions:

```
tee_attest_alloc(len) -> ptr
tee_attest_free(ptr, len)
tee_attest_call(op, op_len, input, input_len) -> (ptr << 32) | len
```

`op` is `verify`, `inspect`, `providers`, `tls13_exporter`, `workload_digest` or `version`; the input and the
answer are UTF-8 JSON (UNIVERSAL §2 and §3). Free the inputs and the answer with
`tee_attest_free`. A trap means the call has no answer: treat it as not verified and start a
new instance.

## Build and test

```bash
rustup target add wasm32-unknown-unknown
node build.mjs          # cargo build, then pkg/tee_attest.wasm and pkg/BUILD.json
node --test test/*.test.js   # the shared vectors, the import section, traps, the pool, TLS end to end
node e2e/browser.mjs         # the same vectors in Chromium: an ordinary page, then a cross-origin isolated one
bun e2e/runtime.mjs          # the same vectors on another runtime (also runs under node and deno)
node bench.mjs
```

`e2e/browser.mjs` takes `playwright-core` from `js/` (run `pnpm install` there first) and a
Chromium at `/usr/bin/chromium` or `$CHROMIUM`. It fails unless the ordinary page gets a
`workers` pool and the isolated page a `shared` one.

`pkg/` is committed, like `js/dist`, so the JavaScript packages work without a Rust
toolchain. A test checks that the committed module is the one `pkg/BUILD.json` records.
