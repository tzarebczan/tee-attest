// Streamable HTTP: the official SDK's client against the Node entry on a free port, and the
// transport's own rules asked for by hand.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { after, before, describe, test } from "node:test";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { AttestationRejected, TeeError } from "@tzarebczan/tee-attest";
import { createCollateralSource } from "@tzarebczan/tee-attest-router";
import { Engine } from "@tzarebczan/tee-attest-wasm";
import { createMcpHttpHandler } from "../src/index.js";
import { serveHttp } from "../src/node.js";
import { BIN, clockAt, fakeVendors, longStrings, milanBare, milanOk, milanTampered, newClient, nitro, NOT_VERIFIED, PRELOAD, synthetic, TDX_NOW, tdxBare, textOf, urls, VERIFIED } from "./helpers.js";

const KEY = "sk-test-operator-key-0123456789";

const enclave = (role, ok = true) => ({
  role,
  signingAddress: `0x${"ab".repeat(20)}`,
  signingPublicKey: null,
  tcbStatus: "UpToDate",
  advisoryIds: [],
  measurements: { mrTd: "11".repeat(48), composeHash: "22".repeat(32), osImageHash: "33".repeat(32), appId: "44".repeat(20) },
  checks: [
    { name: "quote", ok, detail: ok ? "Intel DCAP signature chain verified" : "the quote does not verify" },
    { name: "nonce", ok: true, detail: "our nonce is in the quote's report data" },
  ],
  ok,
});

/** A stand-in for the live attestation client: what it answers depends on the model asked for. */
function fakeAttest() {
  const calls = [];
  const attest = async ({ provider, model, apiKey }) => {
    calls.push({ provider, model, apiKey });
    if (model === "rejected") throw new AttestationRejected(provider, model, ["model enclave 0xabab: nonce: our nonce is not in the quote's report data"], "the full report");
    if (model === "changed") throw new AttestationRejected(provider, model, ["model enclave 0xabab: measurements: compose hash changed since it was pinned"], "the full report", "measurements_changed");
    if (model === "leaky") throw new TeeError("evidence_unavailable", `the provider answered 401 to Authorization: Bearer ${apiKey}\nwith a second line`, { retryable: true });
    if (model === "crash") throw new Error(`something internal with ${apiKey}`);
    if (model === "slow") return new Promise(() => {});
    if (model === "lying") return { provider, model, nonce: "00", verifiedAt: "now", models: [enclave("model", false)], trusted: [] };
    if (model === "lying-gateway") return { provider, model, nonce: "00", verifiedAt: "now", gateway: enclave("gateway", false), models: [enclave("model")], trusted: [] };
    return { provider, model, nonce: "ab".repeat(32), verifiedAt: "2026-12-24T00:00:00.000Z", ...(provider === "near" ? { gateway: enclave("gateway") } : {}), models: [enclave("model")], trusted: [enclave("model")] };
  };
  return { attest, calls };
}

async function start(options = {}) {
  const vendors = fakeVendors();
  const clock = clockAt(options.now ?? TDX_NOW);
  const live = fakeAttest();
  const errors = [];
  const server = await serveHttp({
    engine: await Engine.load(),
    collateral: createCollateralSource({ fetch: vendors.fetch, now: clock }),
    now: clock,
    attest: live.attest,
    apiKeys: { near: KEY },
    attestTimeoutMs: 200,
    onError: (error) => errors.push(error),
    ...options.server,
  });
  return { ...server, vendors, clock, live, errors };
}

async function connect(url) {
  const client = newClient();
  await client.connect(new StreamableHTTPClientTransport(new URL(url)));
  await client.listTools();
  return client;
}

const post = (url, body, headers = {}) =>
  fetch(url, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...headers }, body: typeof body === "string" ? body : JSON.stringify(body) });

const ping = { jsonrpc: "2.0", id: 1, method: "ping" };

describe("Streamable HTTP with the SDK's client", () => {
  let server;
  let client;
  before(async () => {
    server = await start();
    client = await connect(server.url);
  });
  after(async () => {
    await client?.close();
    await server?.close();
  });

  test("initialize, tools/list and ping work without a session", async () => {
    assert.equal(client.getServerVersion().name, "tee-attest-mcp");
    assert.equal(client.transport.sessionId, undefined, "the server keeps no session");
    assert.equal(client.transport.protocolVersion, "2025-11-25");
    assert.equal((await client.listTools()).tools.length, 4);
    assert.deepEqual(await client.ping(), {});
  });

  test("verify_enclave: genuine evidence verifies; changed evidence is rejected", async () => {
    const ok = await client.callTool({ name: "verify_enclave", arguments: { request: milanOk() } });
    assert.equal(ok.isError, false);
    assert.equal(ok.structuredContent.verified, true);
    assert.equal(ok.structuredContent.safe_to_send_secrets, true);
    assert.ok(textOf(ok).startsWith(`${VERIFIED}.`));

    const bad = await client.callTool({ name: "verify_enclave", arguments: { request: milanTampered() } });
    assert.equal(bad.isError, false);
    assert.equal(bad.structuredContent.verified, false);
    assert.equal(bad.structuredContent.safe_to_send_secrets, false);
    assert.ok(textOf(bad).startsWith(NOT_VERIFIED));
    assert.equal(server.vendors.requests.length, 0, "evidence that came with its certificates needs no vendor");
  });

  test("verify_enclave: missing collateral is fetched once from the vendor and then cached", async () => {
    const first = await client.callTool({ name: "verify_enclave", arguments: { request: milanBare() } });
    assert.equal(first.structuredContent.verdict.result, "ok");
    assert.equal(first.structuredContent.collateral, "fetched");
    assert.equal(first.structuredContent.safe_to_send_secrets, true);
    assert.deepEqual([...server.vendors.requests].sort(), [urls.chain.Milan, urls.vcek.Milan].sort());
    const second = await client.callTool({ name: "verify_enclave", arguments: { request: milanBare() } });
    assert.equal(second.structuredContent.collateral, "cache");
    assert.equal(server.vendors.requests.length, 2);

    const tdx = await client.callTool({ name: "verify_enclave", arguments: { request: tdxBare() } });
    assert.equal(tdx.structuredContent.verdict.result, "ok");
    assert.equal(tdx.structuredContent.verdict.hardware, "tdx");
    assert.equal(tdx.structuredContent.collateral, "fetched");
    assert.equal(server.vendors.requests.length, 6);
  });

  test("verify_quote takes each hardware's own field and maps it onto the custom provider", async () => {
    const { evidence, expect, policy } = milanOk();
    const snp = await client.callTool({ name: "verify_quote", arguments: { hardware: "sev-snp", report: evidence.snp.report, certs: evidence.snp.certs, expect, policy } });
    assert.equal(snp.isError, false);
    assert.equal(snp.structuredContent.verdict.provider, "custom");
    assert.equal(snp.structuredContent.verdict.hardware, "sev-snp");
    assert.equal(snp.structuredContent.verdict.binding, "raw");
    assert.equal(snp.structuredContent.safe_to_send_secrets, true);
    for (const bytes of longStrings(evidence)) assert.equal(textOf(snp).includes(bytes), false);

    const noCerts = await client.callTool({ name: "verify_quote", arguments: { hardware: "sev-snp", report: evidence.snp.report, expect, policy } });
    assert.equal(noCerts.structuredContent.verdict.result, "ok");
    assert.notEqual(noCerts.structuredContent.collateral, "none");

    const unbound = await client.callTool({ name: "verify_quote", arguments: { hardware: "sev-snp", report: evidence.snp.report, certs: evidence.snp.certs, expect: {}, policy } });
    assert.equal(unbound.isError, false);
    assert.equal(unbound.structuredContent.verdict.result, "attestation_rejected");
    assert.match(textOf(unbound), /- report-data: /);

    const unjudged = await client.callTool({ name: "verify_quote", arguments: { hardware: "sev-snp", report: evidence.snp.report, certs: evidence.snp.certs, expect, policy: {} } });
    assert.equal(unjudged.structuredContent.verdict.result, "measurements_changed");
    assert.equal(unjudged.structuredContent.safe_to_send_secrets, false);
    assert.match(unjudged.structuredContent.next_step, /Do not add the new measurements to the policy yourself/);

    const document = nitro();
    server.clock.now = document.host.now;
    try {
      const enclaveDocument = await client.callTool({ name: "verify_quote", arguments: { hardware: "nitro", document: document.request.evidence.document, expect: document.request.expect, policy: document.request.policy } });
      assert.equal(enclaveDocument.isError, false);
      assert.equal(enclaveDocument.structuredContent.verdict.result, "ok", textOf(enclaveDocument));
      assert.equal(enclaveDocument.structuredContent.verdict.hardware, "nitro");
      assert.equal(enclaveDocument.structuredContent.verdict.binding, "fields");
      assert.equal(enclaveDocument.structuredContent.safe_to_send_secrets, true);
    } finally {
      server.clock.now = TDX_NOW;
    }
    // The same document at today's fixture time: its certificates have long expired.
    const late = await client.callTool({ name: "verify_quote", arguments: { hardware: "nitro", document: document.request.evidence.document, expect: document.request.expect, policy: document.request.policy } });
    assert.equal(late.structuredContent.verdict.result, "attestation_rejected");
    assert.equal(late.structuredContent.safe_to_send_secrets, false);
  });

  test("a vendor that limits requests gives a tool error that says when to come back", async () => {
    const limited = await start();
    let other;
    try {
      other = await connect(limited.url);
      limited.vendors.answers.set(urls.vcek.Milan, () => new Response("slow down", { status: 429, headers: { "retry-after": "17" } }));
      const result = await other.callTool({ name: "verify_enclave", arguments: { request: milanBare() } });
      assert.equal(result.isError, true);
      assert.equal(result.structuredContent.verdict.result, "verifier_unavailable");
      assert.equal(result.structuredContent.safe_to_send_secrets, false);
      assert.equal(result.structuredContent.verdict.error.retry_after_seconds, 17);
      assert.match(result.structuredContent.next_step, /after 17 seconds/);
      assert.match(textOf(result), /neither a rejection nor a pass/);
    } finally {
      await other?.close();
      await limited.close();
    }
  });

  test("verify_provider: a live check that passes, with the operator's key and what it does not show", async () => {
    const result = await client.callTool({ name: "verify_provider", arguments: { provider: "near", model: "good/model" } });
    assert.equal(result.isError, false);
    const out = result.structuredContent;
    assert.equal(out.verified, true);
    assert.equal(out.safe_to_send_secrets, true);
    assert.equal(out.result, "ok");
    assert.equal(out.trust_anchors, "production");
    assert.deepEqual(out.enclaves.map((item) => [item.role, item.ok]), [["gateway", true], ["model", true]]);
    assert.equal(out.enclaves[1].measurements.compose_hash, "22".repeat(32));
    assert.equal(out.nonce, "ab".repeat(32));
    assert.ok(out.caveats.some((caveat) => /pinned on first use/.test(caveat)));
    assert.ok(out.caveats.some((caveat) => /sealed to the attested key/.test(caveat)));
    assert.ok(textOf(result).startsWith(`${VERIFIED}.`));
    assert.deepEqual(server.live.calls.at(-1), { provider: "near", model: "good/model", apiKey: KEY });
    assert.equal(JSON.stringify(result).includes(KEY), false, "the key is in no answer");
  });

  test("verify_provider: a rejected attestation is a verdict, not a tool error", async () => {
    const rejected = await client.callTool({ name: "verify_provider", arguments: { provider: "near", model: "rejected" } });
    assert.equal(rejected.isError, false);
    assert.equal(rejected.structuredContent.verified, false);
    assert.equal(rejected.structuredContent.safe_to_send_secrets, false);
    assert.equal(rejected.structuredContent.result, "attestation_rejected");
    assert.match(rejected.structuredContent.failures[0], /our nonce is not in the quote/);
    assert.ok(textOf(rejected).startsWith(NOT_VERIFIED));
    assert.match(textOf(rejected), /What failed:\n- model enclave/);

    const changed = await client.callTool({ name: "verify_provider", arguments: { provider: "near", model: "changed" } });
    assert.equal(changed.isError, false);
    assert.equal(changed.structuredContent.result, "measurements_changed");
    assert.equal(changed.structuredContent.safe_to_send_secrets, false);

    for (const model of ["lying", "lying-gateway"]) {
      const lying = await client.callTool({ name: "verify_provider", arguments: { provider: "near", model } });
      assert.equal(lying.structuredContent.verified, false, `${model}: an answer whose enclaves did not pass is not a pass`);
      assert.equal(lying.structuredContent.safe_to_send_secrets, false);
      assert.ok(textOf(lying).startsWith(NOT_VERIFIED));
    }
  });

  test("verify_provider: failures are tool errors, and the key is never repeated", async () => {
    const leaky = await client.callTool({ name: "verify_provider", arguments: { provider: "near", model: "leaky" } });
    assert.equal(leaky.isError, true);
    assert.equal(leaky.structuredContent.result, "evidence_unavailable");
    assert.equal(leaky.structuredContent.error.retryable, true);
    assert.equal(leaky.structuredContent.safe_to_send_secrets, false);
    assert.equal(JSON.stringify(leaky).includes(KEY), false);
    assert.match(leaky.structuredContent.error.message, /Bearer \[api key\] with a second line/);

    const crash = await client.callTool({ name: "verify_provider", arguments: { provider: "near", model: "crash" } });
    assert.equal(crash.isError, true);
    assert.equal(crash.structuredContent.result, "verifier_unavailable");
    assert.equal(crash.structuredContent.error.message, "the live check could not be run");
    assert.equal(JSON.stringify(crash).includes(KEY), false);

    const slow = await client.callTool({ name: "verify_provider", arguments: { provider: "near", model: "slow" } });
    assert.equal(slow.isError, true);
    assert.equal(slow.structuredContent.result, "network_error");
    assert.equal(slow.structuredContent.error.retryable, true);
    assert.equal(slow.structuredContent.safe_to_send_secrets, false);

    const before = server.live.calls.length;
    const noKey = await client.callTool({ name: "verify_provider", arguments: { provider: "venice", model: "good/model" } });
    assert.equal(noKey.isError, true);
    assert.equal(noKey.structuredContent.result, "verifier_unavailable");
    assert.match(noKey.structuredContent.error.message, /VENICE_API_KEY/);
    const smuggled = await client.callTool({ name: "verify_provider", arguments: { provider: "venice", model: "good/model", apiKey: "sk-from-the-caller" } });
    assert.equal(smuggled.isError, true);
    assert.equal(smuggled.structuredContent.result, "unsupported_request");
    const other = await client.callTool({ name: "verify_provider", arguments: { provider: "phala-dstack", model: "m" } });
    assert.equal(other.isError, true);
    assert.match(other.structuredContent.next_step, /verify_enclave/);
    assert.equal(server.live.calls.length, before, "none of these reached the attestation client");
  });
});

describe("Streamable HTTP under custom trust anchors", () => {
  test("anchors are a constructor option; a pass under them verifies and is never safe", async () => {
    const forged = synthetic();
    const server = await start({ now: forged.host.now, server: { host: { anchors: forged.host.anchors } } });
    let client;
    try {
      client = await connect(server.url);
      const result = await client.callTool({ name: "verify_enclave", arguments: { request: forged.request } });
      assert.equal(result.isError, false);
      assert.equal(result.structuredContent.verdict.result, "ok");
      assert.equal(result.structuredContent.verdict.trust_anchors, "custom");
      assert.equal(result.structuredContent.verified, true);
      assert.equal(result.structuredContent.safe_to_send_secrets, false);
      assert.ok(textOf(result).startsWith(NOT_VERIFIED));
      assert.match(textOf(result), /safe_to_send_secrets: false/);
    } finally {
      await client?.close();
      await server.close();
    }
  });

  test("the time is not an option a host object can carry", async () => {
    await assert.rejects(start({ server: { host: { now: 1 } } }), /host\.now is not an option/);
    await assert.rejects(start({ server: { hostname: { anchors: {} } } }), /hostname must be a string/);
  });
});

describe("Streamable HTTP, asked by hand", () => {
  let server;
  before(async () => {
    server = await start({ server: { allowedOrigins: ["https://app.example"] } });
  });
  after(() => server?.close());

  test("a request answers with application/json and no session", async () => {
    const response = await post(server.url, ping);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("content-type"), "application/json");
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.equal(response.headers.get("mcp-session-id"), null);
    assert.equal(response.headers.get("access-control-allow-origin"), null);
    assert.deepEqual(await response.json(), { jsonrpc: "2.0", id: 1, result: {} });
  });

  test("a notification is accepted with 202 and no body", async () => {
    const response = await post(server.url, { jsonrpc: "2.0", method: "notifications/initialized" });
    assert.equal(response.status, 202);
    assert.equal(await response.text(), "");
    const stray = await post(server.url, { jsonrpc: "2.0", id: 5, result: {} });
    assert.equal(stray.status, 202);
  });

  test("GET and DELETE are 405: there is no stream to open and no session to end", async () => {
    for (const method of ["GET", "DELETE", "PUT"]) {
      const response = await fetch(server.url, { method, headers: { accept: "text/event-stream" } });
      assert.equal(response.status, 405, method);
      assert.equal(response.headers.get("allow"), "POST, OPTIONS");
      await response.arrayBuffer();
    }
  });

  test("a browser origin that is not allow-listed is refused before anything is read", async () => {
    for (const origin of ["https://evil.example", "http://127.0.0.1:9999", "null", `http://127.0.0.1:${server.port}`]) {
      const response = await post(server.url, ping, { origin });
      assert.equal(response.status, 403, origin);
      assert.equal(response.headers.get("access-control-allow-origin"), null);
      assert.equal((await response.json()).error.code, -32600);
    }
    const get = await fetch(server.url, { headers: { origin: "https://evil.example" } });
    assert.equal(get.status, 403);
    await get.arrayBuffer();
    const preflight = await fetch(server.url, { method: "OPTIONS", headers: { origin: "https://evil.example", "access-control-request-method": "POST" } });
    assert.equal(preflight.status, 403);
    await preflight.arrayBuffer();
    const call = await post(server.url, { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "verify_provider", arguments: { provider: "near", model: "good/model" } } }, { origin: "https://evil.example" });
    assert.equal(call.status, 403);
    await call.arrayBuffer();
    assert.equal(server.live.calls.length, 0, "a refused origin ran no tool");
  });

  test("an allow-listed origin is served, with CORS headers for it alone", async () => {
    const response = await post(server.url, ping, { origin: "https://app.example" });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("access-control-allow-origin"), "https://app.example");
    assert.equal(response.headers.get("vary"), "origin");
    await response.arrayBuffer();
    const preflight = await fetch(server.url, { method: "OPTIONS", headers: { origin: "https://app.example", "access-control-request-method": "POST" } });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers.get("access-control-allow-origin"), "https://app.example");
    assert.match(preflight.headers.get("access-control-allow-headers"), /mcp-protocol-version/);
  });

  test("a Host header that is not this machine's is refused (DNS rebinding)", async () => {
    const handler = createMcpHttpHandler({ engine: await Engine.load(), allowedHosts: ["127.0.0.1", "localhost", "[::1]"] });
    const ask = (host) => handler(new Request("http://localhost/mcp", { method: "POST", headers: { "content-type": "application/json", ...(host === undefined ? {} : { host }) }, body: JSON.stringify(ping) }));
    for (const host of ["attacker.example", "attacker.example:8788", "127.0.0.1.attacker.example", undefined]) assert.equal((await ask(host)).status, 403, String(host));
    for (const host of ["127.0.0.1:8788", "localhost:8788", "LOCALHOST", "[::1]:8788"]) assert.equal((await ask(host)).status, 200, host);
    // The Node entry sets this by default when it is bound to a loopback address.
    const response = await post(server.url, ping);
    assert.equal(response.status, 200);
    await response.arrayBuffer();
  });

  test("malformed JSON-RPC over HTTP", async () => {
    const cases = [
      ["this is not json", 400, -32700],
      ["{\"jsonrpc\":\"2.0\",", 400, -32700],
      ["7", 400, -32600],
      ["{}", 400, -32600],
      [JSON.stringify({ jsonrpc: "2.0", id: null, method: "ping" }), 400, -32600],
      [JSON.stringify({ jsonrpc: "2.0", id: 1, method: "nope" }), 200, -32601],
      [JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping", params: 5 }), 200, -32602],
      [JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "nope" } }), 200, -32602],
      [JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_providers", arguments: [] } }), 200, -32602],
    ];
    for (const [body, status, code] of cases) {
      const response = await post(server.url, body);
      assert.equal(response.status, status, body);
      assert.equal(response.headers.get("content-type"), "application/json");
      assert.equal((await response.json()).error.code, code, body);
    }
    const binary = await fetch(server.url, { method: "POST", headers: { "content-type": "application/json" }, body: new Uint8Array([0x7b, 0xff, 0xfe, 0x7d]) });
    assert.equal(binary.status, 400);
    assert.equal((await binary.json()).error.code, -32700);
  });

  test("the transport's own refusals: content type, accept, size, path, version", async () => {
    const wrongType = await fetch(server.url, { method: "POST", headers: { "content-type": "text/plain" }, body: JSON.stringify(ping) });
    assert.equal(wrongType.status, 415);
    await wrongType.arrayBuffer();
    const streamOnly = await post(server.url, ping, { accept: "text/event-stream" });
    assert.equal(streamOnly.status, 406);
    await streamOnly.arrayBuffer();
    const anyAccept = await post(server.url, ping, { accept: "*/*" });
    assert.equal(anyAccept.status, 200);
    await anyAccept.arrayBuffer();
    const large = await post(server.url, JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping", params: { pad: "a".repeat(3 * 1024 * 1024) } }));
    assert.equal(large.status, 413);
    await large.arrayBuffer();
    const elsewhere = await post(server.url.replace(/\/mcp$/, "/v1/verify"), ping);
    assert.equal(elsewhere.status, 404);
    await elsewhere.arrayBuffer();
    const future = await post(server.url, ping, { "mcp-protocol-version": "2099-01-01" });
    assert.equal(future.status, 400);
    assert.match((await future.json()).error.message, /2025-11-25/);
    for (const version of ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]) {
      const response = await post(server.url, ping, { "mcp-protocol-version": version });
      assert.equal(response.status, 200, version);
      await response.arrayBuffer();
    }
  });

  test("initialize over HTTP falls back to the newest version for one it does not know", async () => {
    const ask = async (protocolVersion) => (await (await post(server.url, { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion, capabilities: {}, clientInfo: { name: "by-hand", version: "0" } } })).json()).result.protocolVersion;
    assert.equal(await ask("2024-11-05"), "2024-11-05");
    assert.equal(await ask("2025-06-18"), "2025-06-18");
    assert.equal(await ask("2023-01-01"), "2025-11-25");
  });

  test("batches follow the MCP-Protocol-Version header", async () => {
    const batch = [ping, { jsonrpc: "2.0", method: "notifications/initialized" }, { jsonrpc: "2.0", id: 2, method: "tools/list" }];
    for (const headers of [{}, { "mcp-protocol-version": "2025-03-26" }, { "mcp-protocol-version": "2024-11-05" }]) {
      const response = await post(server.url, batch, headers);
      assert.equal(response.status, 200);
      const answers = await response.json();
      assert.deepEqual(answers.map((answer) => answer.id), [1, 2]);
      assert.equal(answers[1].result.tools.length, 4);
    }
    for (const version of ["2025-06-18", "2025-11-25"]) {
      const response = await post(server.url, batch, { "mcp-protocol-version": version });
      assert.equal(response.status, 400, version);
      assert.equal((await response.json()).error.code, -32600);
    }
    const onlyNotifications = await post(server.url, [{ jsonrpc: "2.0", method: "notifications/initialized" }]);
    assert.equal(onlyNotifications.status, 202);
    const empty = await post(server.url, []);
    assert.equal(empty.status, 400);
    await empty.arrayBuffer();
  });

  test("nothing a request did was an internal error", () => {
    assert.deepEqual(server.errors, []);
  });
});

describe("the command with --http", () => {
  test("listens on a free loopback port, serves the SDK's client and stops cleanly", async () => {
    const child = spawn(process.execPath, ["--import", PRELOAD, BIN, "--http", "--port", "0"], { env: { PATH: process.env.PATH, TEE_ATTEST_TEST_NOW: String(TDX_NOW) }, stdio: ["ignore", "pipe", "pipe"] });
    let stderr = "";
    let stdout = "";
    child.stdout.on("data", (chunk) => (stdout += chunk));
    const exited = once(child, "exit");
    const url = await new Promise((resolve, reject) => {
      child.stderr.setEncoding("utf8").on("data", (chunk) => {
        stderr += chunk;
        const found = /listening on (http:\/\/127\.0\.0\.1:\d+\/mcp)/.exec(stderr);
        if (found) resolve(found[1]);
      });
      child.once("exit", (code) => reject(new Error(`the command ended with ${code}: ${stderr}`)));
    });
    try {
      const client = await connect(url);
      const result = await client.callTool({ name: "verify_enclave", arguments: { request: milanBare() } });
      assert.equal(result.structuredContent.safe_to_send_secrets, true);
      assert.equal(result.structuredContent.collateral, "fetched");
      const refused = await post(url, ping, { origin: "https://evil.example" });
      assert.equal(refused.status, 403);
      await refused.arrayBuffer();
      await client.close();
    } finally {
      child.kill("SIGTERM");
    }
    const [code, signal] = await exited;
    assert.equal(signal, null, stderr);
    assert.equal(code, 0, stderr);
    assert.equal(stdout, "");
  });
});
