# @tzarebczan/tee-attest-mcp

A Model Context Protocol server so that an agent can check an enclave, a confidential VM, a
sandbox or a confidential-inference endpoint **before it sends secrets there**. It verifies
Intel TDX, AMD SEV-SNP and AWS Nitro attestation with the [WebAssembly engine](../wasm/README.md)
and fetches the vendor collateral through the [router's](../router/README.md) cache.

The contract is [spec/UNIVERSAL.md](../spec/UNIVERSAL.md) (§10.7). Not published to npm yet.

```bash
pnpm install
node bin/tee-attest-mcp.mjs                  # one client over stdio
node bin/tee-attest-mcp.mjs --http           # Streamable HTTP on http://127.0.0.1:8788/mcp
```

In an MCP client's configuration:

```json
{ "mcpServers": { "tee-attest": { "command": "node", "args": ["/path/to/mcp/bin/tee-attest-mcp.mjs"] } } }
```

## Tools

| Tool | Takes | Does |
|---|---|---|
| `list_providers` | nothing | the provider registry: hardware, evidence shape, bindings, and what is known not to be covered. Verifies nothing |
| `verify_enclave` | `{ request }` | the universal request (spec §2.1): `{ provider, evidence, expect, policy, binding?, collateral? }`. Collateral the request lacks is fetched |
| `verify_attestation` | `{ provider, evidence, expect, policy, expected_workload_digest?, workload_manifest?, binding?, collateral? }` | the same check with its fields at the top level and the workload that must run (spec §8.3): for `browser-tee`, and any provider whose guest binds a workload digest |
| `verify_quote` | `{ hardware, quote \| report (+ certs) \| document, expect, policy, binding? }` | one raw piece of hardware evidence, through the `custom` provider. `expect` and `policy` are required |
| `verify_provider` | `{ provider: "near" \| "venice", model }` | a live check: the server makes a nonce, fetches the provider's evidence and verifies it with the `Attestor` of [`@tzarebczan/tee-attest`](../js/README.md) |

All five are read-only (`readOnlyHint`). The four that verify can reach the network
(`openWorldHint`): Intel's and AMD's certificate services, and for `verify_provider` the
provider and NVIDIA's attestation service.

### What a result says

`verify_enclave`, `verify_attestation` and `verify_quote` answer with structured content and one text block:

```jsonc
{
  "verified": true,                 // every required check passed
  "safe_to_send_secrets": true,     // verified AND under the hardware vendor's production roots
  "summary": "VERIFIED. gcp-cvm, AMD SEV-SNP, binding raw: every required check passed …",
  "verdict": { … },                 // the engine's verdict, unchanged (spec §3)
  "collateral": "fetched",          // request | fetched | cache | none
  "caveats": [ … ],                 // what this pass does not show
  "next_step": "…"                  // for errors and rejections: what to do
}
```

- **Act on `safe_to_send_secrets`.** It is true only when the verdict is ok **and**
  `trust_anchors` is `"production"`. Under custom trust anchors a pass has `verified: true`
  and `safe_to_send_secrets: false`.
- **The text starts with `VERIFIED` or with `NOT VERIFIED — do not send secrets`**, lists the
  failed checks in plain words, and ends with the line `safe_to_send_secrets: true|false`. It
  starts with `VERIFIED` only when `safe_to_send_secrets` is true. Many clients show a model
  only the text, so the advice is complete there.
- **`isError`** is true for `evidence_malformed`, `unsupported_request` and
  `verifier_unavailable`, each with what to do next. A rejection (`attestation_rejected`,
  `measurements_changed`) is a real verdict: `isError` is false and the text says not to
  send secrets.
- **The text never repeats the evidence.** Text that came from the engine or a library is put
  on one line, cut to a bounded length, and cannot contain the words `VERIFIED` or
  `safe_to_send_secrets`: only the server's own first and last line say those, whatever a
  hostile endpoint put into its evidence. For a pass the text lists the measurement digests.

`verify_provider` answers `{ verified, safe_to_send_secrets, summary, provider, model, result,
trust_anchors, enclaves, failures, caveats, nonce?, verified_at?, error?, next_step? }` under
the same rules.

### What a pass does not show

The tool descriptions say this to the model; it bears repeating to whoever deploys it.

- With `policy.measurements: "any"` a pass shows genuine, non-debug hardware bound to the
  expected values. It does not show which software runs there. Name the measurements you
  accept (`{"allow": [...]}`) to pin software.
- A binding is worth what the expected values are worth. A nonce the caller did not make for
  this check, or a TLS exporter that is not the caller's own connection's, shows nothing
  about freshness. The server cannot tell where a caller's `expect` came from.
- A pass says nothing about a channel other than the one the evidence is bound to.
- `verify_provider`: the measurements are pinned on first use, not reviewed by anybody; a
  prompt is protected only when it is sealed to the attested key or sent over TLS pinned to
  the attested gateway; Venice's wire does not bind the key that signs replies.
- A provider's own claim to be verified is never read: a `verified` field in evidence makes
  the evidence malformed.

## What a call cannot say

The time, the trust anchors and the registered providers are the server's, set by its
operator. No tool has a parameter for them, every tool's input schema is closed
(`additionalProperties: false`), and the engine's request schema is closed too. A call with
`host`, `now`, `anchors` or `providers`, beside the request or inside it, is refused with
`unsupported_request`.

API keys for `verify_provider` come from the server's environment. There is no parameter for
a key, a call that carries one is refused, and a key is never repeated in an answer. Without
a key the tool says which variable the operator must set.

No call can make the server fetch an address of the caller's choosing: the collateral source
fetches only the vendor URLs the engine derived from the evidence (see the router), and
`verify_provider` only the two providers' fixed addresses.

## Configuration

| Variable (flag) | Meaning |
|---|---|
| `--http` | serve Streamable HTTP in place of stdio |
| `PORT` (`--port`), `HOST` (`--host`) | where `--http` listens. Default `127.0.0.1:8788`. Port 0 picks a free one |
| `TEE_ATTEST_MCP_ALLOW_ORIGINS` (`--allow-origin`, repeatable) | browser origins that may call `--http`. Default none |
| `TEE_ATTEST_MCP_ALLOW_HOSTS` (`--allow-host`, repeatable) | names the server answers to in the `Host` header. Default: the loopback names, when bound to a loopback address |
| `TEE_ATTEST_POOL` (`--pool`) | worker threads that verify. Default 0 for stdio, up to 4 for `--http` |
| `TEE_ATTEST_ANCHORS` | JSON: roots in place of the vendors' (tests, a private PKI). Verdicts under them say `trust_anchors: "custom"` and are never `safe_to_send_secrets` |
| `TEE_ATTEST_PROVIDERS` | JSON: a list of provider descriptors to register (spec §9.3) |
| `NEAR_API_KEY`, `VENICE_API_KEY` | the operator's keys for `verify_provider` |
| `TEE_ATTEST_PINS` | a file that keeps the measurements `verify_provider` saw on first use. Without it they are kept in memory, which for a stdio server means one client session |

In stdio mode standard output carries only protocol messages; logs go to standard error.

## Transports

**stdio**: one JSON-RPC message per line. A line larger than 2 MiB is refused and the next
one is still read. The server ends when its input ends, after answering what it was asked.

**Streamable HTTP**: `POST /mcp` with one JSON-RPC message answers with `application/json`.
The server never opens an event stream and keeps no session: `GET` and `DELETE` are 405, a
notification is 202, and no `Mcp-Session-Id` is issued. `MCP-Protocol-Version` is honoured
(an unsupported value is 400; without the header 2025-03-26 is assumed, as the protocol says).

- **Origin**: a request with an `Origin` header that is not allow-listed is refused with 403
  before its body is read. A browser page therefore cannot drive a server on your machine,
  including through DNS rebinding. Clients that are not browsers send no `Origin`.
  `--allow-origin '*'` lets every origin in and turns this off.
- **Host**: bound to a loopback address, the server answers only to `127.0.0.1`,
  `localhost` or `[::1]` in the `Host` header.
- **Binding**: `127.0.0.1` unless `--host` says otherwise. The server has no authentication:
  do not bind it to a public address without something in front of it that has.

**Protocol**: versions `2025-11-25`, `2025-06-18`, `2025-03-26` and `2024-11-05`.
`initialize` answers with the client's version when it is one of these and with the newest
otherwise. Methods: `initialize`, `notifications/initialized`, `ping`, `tools/list`,
`tools/call`. JSON-RPC batches are taken under the two versions that have them (at most 32
messages, run one after the other) and refused under the later ones.

| Error | When |
|---|---|
| `-32700` | the message is not JSON (HTTP 400) |
| `-32600` | not a JSON-RPC 2.0 message, an `id` that is not a string or number, a batch where none is allowed, nesting deeper than 64 levels (HTTP 400) |
| `-32601` | any other method |
| `-32602` | `params` or `arguments` that are not objects, an unknown tool, a bad `initialize` |
| `-32603` | the server failed. The answer does not say why; the server's log does |

Arguments that do not fit a tool's schema (a wrong type, a missing field, a field the tool
does not have) are answered as a tool result with `isError: true` and `unsupported_request`,
not as a protocol error, so that a model can read why and correct the call.

## In your own server

The protocol is written by hand: there is no MCP SDK at run time. `src/index.js` uses Web
APIs only.

```js
import { Engine } from "@tzarebczan/tee-attest-wasm";
import { createCollateralSource } from "@tzarebczan/tee-attest-router";
import { createMcpHttpHandler, createMcpServer } from "@tzarebczan/tee-attest-mcp";
import { createLiveAttest, serveHttp, serveStdio } from "@tzarebczan/tee-attest-mcp/node";

const options = {
  engine: await Engine.load(),                       // or pool: a VerifierPool
  collateral: createCollateralSource({ fetch }),     // leave out and nothing is fetched
  host: { anchors, providers },                      // optional; never the time
  attest: createLiveAttest(),                        // verify_provider's live check (Node)
  apiKeys: { near: process.env.NEAR_API_KEY },
};

const handler = createMcpHttpHandler({ ...options, allowedOrigins: [], allowedHosts: ["127.0.0.1", "localhost"] });
// handler: (Request) => Promise<Response>

await serveHttp({ ...options, port: 8788, hostname: "127.0.0.1" });   // node:http
serveStdio(createMcpServer(options));                                 // stdin and stdout
```

`attest` is `({ provider, model, apiKey }) => Promise<Attestation>`: resolve with an
attestation as `@tzarebczan/tee-attest` gives it, throw its `AttestationRejected` for a
rejection, anything else for a failure. `createMcpServer(options).callTool(name, args)` runs
a tool with no protocol around it.

## Tests

```bash
pnpm check                       # node --test, one file at a time, no network
TEE_ATTEST_LIVE=1 pnpm test      # also the real command against AMD's and Intel's services
                                 # (and near / venice when NEAR_API_KEY / VENICE_API_KEY are set)
```

The tests drive the real command with the official MCP SDK's client, over stdio and over
Streamable HTTP, on the genuine vectors; the SDK is a development dependency only. Its client
validates every structured result against the tool's `outputSchema`. Vendors are answered
from recorded fixtures and `verify_provider` by a stand-in, so nothing but the live test
uses the network.

## Not done

- No authentication, no rate limit per caller, no resumable streams, no server-to-client
  requests: this server only answers.
- `verify_provider` against the real providers is only run by the opt-in live test.
- `verify_quote` takes certificates for SEV-SNP as `certs`; a certificate table or a product
  hint goes through `verify_enclave` (`evidence.snp.cert_table`, `evidence.snp.product`).
