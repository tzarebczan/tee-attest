// The real command over stdio, driven by the official SDK's client and by hand.

import assert from "node:assert/strict";
import { after, before, describe, test } from "node:test";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { EmptyResultSchema, LATEST_PROTOCOL_VERSION } from "@modelcontextprotocol/sdk/types.js";
import { BIN, longStrings, milanBare, milanOk, milanTampered, newClient, NOT_VERIFIED, PRELOAD, rawStdio, synthetic, TDX_NOW, tdxBare, textOf, urls, VERIFIED } from "./helpers.js";

async function connect({ env = {}, now = TDX_NOW } = {}) {
  const transport = new StdioClientTransport({ command: process.execPath, args: ["--import", PRELOAD, BIN], env: { PATH: process.env.PATH, TEE_ATTEST_TEST_NOW: String(now), ...env }, stderr: "pipe" });
  let stderr = "";
  transport.stderr.on("data", (chunk) => {
    stderr += chunk;
  });
  const client = newClient();
  await client.connect(transport);
  return { client, transport, stderr: () => stderr, asked: () => [...stderr.matchAll(/^test-vendor: (.+)$/gm)].map((match) => match[1]) };
}

async function until(condition, what) {
  const deadline = Date.now() + 5000;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

const initialize = (protocolVersion, id = 1) => ({ jsonrpc: "2.0", id, method: "initialize", params: { protocolVersion, capabilities: {}, clientInfo: { name: "by-hand", version: "0" } } });

describe("the command over stdio with the SDK's client", () => {
  let session;
  let tools;
  before(async () => {
    session = await connect();
    tools = (await session.client.listTools()).tools;
  });
  after(() => session.client.close());

  test("initialize agrees on the client's version and says what the server is", () => {
    assert.equal(session.client.getServerVersion().name, "tee-attest-mcp");
    assert.equal(session.client.getServerVersion().version, "0.1.0");
    assert.deepEqual(session.client.getServerCapabilities(), { tools: { listChanged: false } });
    assert.match(session.client.getInstructions(), /safe_to_send_secrets/);
    assert.equal(LATEST_PROTOCOL_VERSION, "2025-11-25", "the SDK asks for the version this server calls newest");
  });

  test("tools/list has the five tools, each with schemas and honest annotations", () => {
    assert.deepEqual(tools.map((tool) => tool.name).sort(), ["list_providers", "verify_attestation", "verify_enclave", "verify_provider", "verify_quote"]);
    for (const tool of tools) {
      assert.equal(tool.inputSchema.type, "object", tool.name);
      assert.equal(tool.inputSchema.additionalProperties, false, `${tool.name} takes no field it does not name`);
      assert.equal(tool.outputSchema.type, "object", tool.name);
      assert.equal(tool.annotations.readOnlyHint, true, tool.name);
      assert.equal(tool.annotations.openWorldHint, tool.name !== "list_providers", `${tool.name} openWorldHint`);
      assert.ok(tool.description.length > 100, tool.name);
      for (const field of ["host", "now", "anchors", "providers", "apiKey", "api_key"]) assert.equal(Object.hasOwn(tool.inputSchema.properties, field), false, `${tool.name} has no ${field} parameter`);
    }
    const text = Object.fromEntries(tools.map((tool) => [tool.name, tool.description]));
    assert.match(text.verify_enclave, /not which software runs/);
    assert.match(text.verify_enclave, /did not choose or observe yourself shows nothing about freshness/);
    assert.match(text.verify_quote, /not which software runs/);
    assert.match(text.verify_provider, /never put a key in a tool call/);
    assert.deepEqual(tools.find((tool) => tool.name === "verify_quote").inputSchema.required, ["hardware", "expect", "policy"]);
  });

  test("ping answers", async () => {
    assert.deepEqual(await session.client.ping(), {});
  });

  test("list_providers gives the registry", async () => {
    const result = await session.client.callTool({ name: "list_providers", arguments: {} });
    assert.equal(result.isError, false);
    const ids = result.structuredContent.providers.map((provider) => provider.id);
    assert.deepEqual(ids, ["near", "venice", "phala-dstack", "gcp-cvm", "aws-nitro", "tank", "sandbox", "browser-tee", "custom"]);
    assert.equal(result.structuredContent.custom_trust_anchors, false);
    assert.deepEqual(result.structuredContent.providers.filter((provider) => provider.live_check).map((provider) => provider.id), ["near", "venice"]);
    assert.match(textOf(result), /aws-nitro/);
  });

  test("verify_enclave: a genuine AMD Milan report verifies and is safe", async () => {
    const request = milanOk();
    const result = await session.client.callTool({ name: "verify_enclave", arguments: { request } });
    assert.equal(result.isError, false);
    const out = result.structuredContent;
    assert.equal(out.verified, true);
    assert.equal(out.safe_to_send_secrets, true);
    assert.equal(out.verdict.result, "ok");
    assert.equal(out.verdict.trust_anchors, "production");
    assert.equal(out.verdict.engine.name, "tee-attest-core");
    assert.equal(out.collateral, "none");
    assert.ok(out.summary.startsWith(VERIFIED));
    const text = textOf(result);
    assert.ok(text.startsWith(`${VERIFIED}.`), text);
    assert.match(text, /safe_to_send_secrets: true/);
    assert.match(text, /accepts any software/, "a pass under measurements \"any\" says what it does not show");
    for (const bytes of longStrings(request.evidence)) assert.equal(text.includes(bytes), false, "the text does not repeat the evidence");
  });

  test("verify_enclave: the same report with one byte changed is rejected, as a verdict", async () => {
    const result = await session.client.callTool({ name: "verify_enclave", arguments: { request: milanTampered() } });
    assert.equal(result.isError, false, "a rejection is a real verdict, not a tool error");
    const out = result.structuredContent;
    assert.equal(out.verified, false);
    assert.equal(out.safe_to_send_secrets, false);
    assert.equal(out.verdict.result, "attestation_rejected");
    const text = textOf(result);
    assert.ok(text.startsWith(NOT_VERIFIED), text);
    assert.match(text, /- quote: the hardware vendor's signature on the evidence did not verify/);
    assert.match(text, /safe_to_send_secrets: false/);
  });

  test("verify_enclave: missing AMD certificates are fetched from the vendor, then served from the cache", async () => {
    const first = await session.client.callTool({ name: "verify_enclave", arguments: { request: milanBare() } });
    assert.equal(first.structuredContent.verdict.result, "ok");
    assert.equal(first.structuredContent.safe_to_send_secrets, true);
    assert.equal(first.structuredContent.collateral, "fetched");
    await until(() => session.asked().length >= 2, "the vendor requests");
    assert.deepEqual(session.asked().sort(), [urls.chain.Milan, urls.vcek.Milan].sort());

    const second = await session.client.callTool({ name: "verify_enclave", arguments: { request: milanBare() } });
    assert.equal(second.structuredContent.verdict.result, "ok");
    assert.equal(second.structuredContent.collateral, "cache");
    assert.match(textOf(second), /from this server's cache/);
  });

  test("verify_quote: a bare TDX quote, with Intel's collateral fetched", async () => {
    const { evidence, expect, policy } = tdxBare();
    const before = session.asked().length;
    const result = await session.client.callTool({ name: "verify_quote", arguments: { hardware: "tdx", quote: evidence.tdx.quote, expect, policy } });
    assert.equal(result.isError, false);
    assert.equal(result.structuredContent.verdict.result, "ok");
    assert.equal(result.structuredContent.verdict.provider, "custom");
    assert.equal(result.structuredContent.verdict.hardware, "tdx");
    assert.equal(result.structuredContent.safe_to_send_secrets, true);
    assert.equal(result.structuredContent.collateral, "fetched");
    await until(() => session.asked().length >= before + 4, "Intel's four answers");
    assert.deepEqual(session.asked().slice(before).sort(), Object.values(urls.intel).sort());
  });

  test("a call cannot bring the time, the trust anchors or a provider registration", async () => {
    const forged = synthetic();
    const attempts = [
      { request: forged.request, anchors: forged.host.anchors },
      { request: forged.request, host: { anchors: forged.host.anchors, now: forged.host.now } },
      { request: milanOk(), now: 1 },
      { request: milanOk(), providers: [] },
      { request: { ...milanOk(), now: 1 } },
      { request: { ...forged.request, host: forged.host } },
      { request: { ...forged.request, anchors: forged.host.anchors } },
    ];
    for (const args of attempts) {
      const result = await session.client.callTool({ name: "verify_enclave", arguments: args });
      assert.equal(result.isError, true, JSON.stringify(Object.keys(args)));
      assert.equal(result.structuredContent.verdict.result, "unsupported_request");
      assert.equal(result.structuredContent.verified, false);
      assert.equal(result.structuredContent.safe_to_send_secrets, false);
      assert.ok(textOf(result).startsWith(NOT_VERIFIED));
    }
    const quote = await session.client.callTool({ name: "verify_quote", arguments: { hardware: "sev-snp", report: forged.request.evidence.snp.report, certs: forged.request.evidence.snp.certs, expect: forged.request.expect, policy: forged.request.policy, anchors: forged.host.anchors } });
    assert.equal(quote.isError, true);
    assert.equal(quote.structuredContent.safe_to_send_secrets, false);

    // And without the forged roots, the report made under them fails on its signature chain.
    const honest = await session.client.callTool({ name: "verify_enclave", arguments: { request: forged.request } });
    assert.equal(honest.isError, false);
    assert.equal(honest.structuredContent.verdict.result, "attestation_rejected");
    assert.equal(honest.structuredContent.safe_to_send_secrets, false);
  });

  test("arguments of the wrong type are refused in words the model can act on", async () => {
    const cases = [
      ["verify_enclave", {}],
      ["verify_enclave", { request: "the evidence" }],
      ["verify_enclave", { request: { provider: 7, evidence: {} } }],
      ["verify_enclave", { request: { provider: "custom", evidence: "00" } }],
      ["verify_enclave", { request: { provider: "custom", evidence: {}, expect: [] } }],
      ["verify_quote", { hardware: "sgx", quote: "00", expect: {}, policy: {} }],
      ["verify_quote", { hardware: "tdx", quote: 5, expect: {}, policy: {} }],
      ["verify_quote", { hardware: "tdx", quote: "00" }],
      ["verify_quote", { hardware: "tdx", report: "00", expect: {}, policy: {} }],
      ["verify_quote", { hardware: "nitro", document: "00", certs: ["00"], expect: {}, policy: {} }],
      ["verify_provider", { provider: "near" }],
      ["verify_provider", { provider: "near", model: 5 }],
      ["verify_provider", { provider: "near", model: "m", apiKey: "sk-not-a-real-key" }],
    ];
    for (const [name, args] of cases) {
      const result = await session.client.callTool({ name, arguments: args });
      assert.equal(result.isError, true, `${name} ${JSON.stringify(args)}`);
      assert.equal(result.structuredContent.verified, false);
      assert.equal(result.structuredContent.safe_to_send_secrets, false);
      assert.equal(result.structuredContent.verdict?.result ?? result.structuredContent.result, "unsupported_request");
      assert.ok(textOf(result).startsWith(NOT_VERIFIED), textOf(result));
      assert.equal(textOf(result).includes("sk-not-a-real-key"), false);
    }
    const listed = await session.client.callTool({ name: "list_providers", arguments: { now: 1 } });
    assert.equal(listed.isError, true);
    assert.equal(listed.structuredContent, undefined);
  });

  test("evidence that cannot be read is a tool error that says what to do", async () => {
    const result = await session.client.callTool({ name: "verify_quote", arguments: { hardware: "tdx", quote: "00", expect: { report_data: "11".repeat(64) }, policy: { measurements: "any" } } });
    assert.equal(result.isError, true);
    assert.equal(result.structuredContent.verdict.result, "evidence_malformed");
    assert.match(result.structuredContent.next_step, /exactly as the endpoint returned it/);
    const text = textOf(result);
    assert.ok(text.startsWith(NOT_VERIFIED));
    assert.equal(/[\t\r]/.test(text), false, "the engine's message is put on one line");
  });

  test("verify_provider without the operator's key says so and asks for no key", async () => {
    const result = await session.client.callTool({ name: "verify_provider", arguments: { provider: "near", model: "some/model" } });
    assert.equal(result.isError, true);
    assert.equal(result.structuredContent.result, "verifier_unavailable");
    assert.equal(result.structuredContent.safe_to_send_secrets, false);
    assert.match(result.structuredContent.error.message, /NEAR_API_KEY/);
    assert.match(result.structuredContent.next_step, /Do not put an API key in a tool call/);
    assert.ok(textOf(result).startsWith(NOT_VERIFIED));
  });

  test("verify_provider refuses every other provider and says how to check it", async () => {
    for (const provider of ["aws-nitro", "tank", "nobody-knows-me"]) {
      const result = await session.client.callTool({ name: "verify_provider", arguments: { provider, model: "m" } });
      assert.equal(result.isError, true, provider);
      assert.equal(result.structuredContent.result, "unsupported_request");
      assert.equal(result.structuredContent.safe_to_send_secrets, false);
      assert.match(result.structuredContent.next_step, /fresh random nonce of your own/);
      assert.match(result.structuredContent.next_step, /verify_enclave/);
      assert.equal(textOf(result).includes("nobody-knows-me"), false, "an id this server does not know is not repeated");
    }
  });

  test("an unknown tool and an unknown method are protocol errors", async () => {
    await assert.rejects(session.client.callTool({ name: "send_secrets", arguments: {} }), (error) => error.code === -32602);
    await assert.rejects(session.client.callTool({ name: "constructor", arguments: {} }), (error) => error.code === -32602);
    await assert.rejects(session.client.request({ method: "secrets/send" }, EmptyResultSchema), (error) => error.code === -32601);
    await assert.rejects(session.client.request({ method: "tools/call", params: { name: "list_providers", arguments: "none" } }, EmptyResultSchema), (error) => error.code === -32602);
    await assert.rejects(session.client.request({ method: "tools/call", params: { arguments: {} } }, EmptyResultSchema), (error) => error.code === -32602);
    await assert.rejects(session.client.request({ method: "tools/list", params: { cursor: "page-2" } }, EmptyResultSchema), (error) => error.code === -32602);
  });
});

describe("the command over stdio under custom trust anchors", () => {
  test("anchors come from the server's environment; a pass under them is never safe", async () => {
    const forged = synthetic();
    const session = await connect({ now: forged.host.now, env: { TEE_ATTEST_ANCHORS: JSON.stringify(forged.host.anchors) } });
    try {
      await session.client.listTools();
      const result = await session.client.callTool({ name: "verify_enclave", arguments: { request: forged.request } });
      assert.equal(result.isError, false);
      const out = result.structuredContent;
      assert.equal(out.verdict.result, "ok");
      assert.equal(out.verdict.trust_anchors, "custom");
      assert.equal(out.verified, true);
      assert.equal(out.safe_to_send_secrets, false);
      const text = textOf(result);
      assert.ok(text.startsWith(NOT_VERIFIED), text);
      assert.match(text, /custom trust anchors/);
      assert.match(text, /safe_to_send_secrets: false/);
      assert.equal(text.includes(`\n${VERIFIED}`), false);

      const listed = await session.client.callTool({ name: "list_providers", arguments: {} });
      assert.equal(listed.structuredContent.custom_trust_anchors, true);
      assert.match(session.stderr(), /WARNING: custom trust anchors/);
    } finally {
      await session.client.close();
    }
  });

  test("configuration that is not JSON stops the command", async () => {
    const raw = rawStdio({ now: TDX_NOW, env: { TEE_ATTEST_ANCHORS: "{not json" } });
    const { code, stdout, stderr } = await raw.stop();
    assert.equal(code, 2);
    assert.equal(stdout, "");
    assert.match(stderr, /TEE_ATTEST_ANCHORS is not JSON/);
  });
});

describe("the command over stdio, spoken to by hand", () => {
  test("initialize answers a known version with that version and an unknown one with the newest", async () => {
    for (const [asked, answered] of [
      ["2025-11-25", "2025-11-25"],
      ["2025-06-18", "2025-06-18"],
      ["2025-03-26", "2025-03-26"],
      ["2024-11-05", "2024-11-05"],
      ["2024-10-07", "2025-11-25"],
      ["1999-01-01", "2025-11-25"],
      ["2099-01-01", "2025-11-25"],
    ]) {
      const raw = rawStdio({ now: TDX_NOW });
      raw.send(initialize(asked));
      const answer = await raw.next();
      assert.equal(answer.result.protocolVersion, answered, asked);
      assert.equal((await raw.stop()).code, 0);
    }
  });

  test("malformed input is answered with JSON-RPC errors and never ends the server", async () => {
    const raw = rawStdio({ now: TDX_NOW });
    const expectError = async (line, code, id = null) => {
      raw.send(line);
      const answer = await raw.next();
      assert.equal(answer.jsonrpc, "2.0");
      assert.equal(answer.error.code, code, typeof line === "string" ? line.slice(0, 80) : JSON.stringify(line));
      assert.equal(answer.id, id);
      assert.equal(answer.result, undefined);
    };
    await expectError("this is not json", -32700);
    await expectError("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":", -32700);
    await expectError(Buffer.from([0x7b, 0xff, 0xfe, 0x7d]), -32700);
    await expectError("7", -32600);
    await expectError("null", -32600);
    await expectError("\"initialize\"", -32600);
    await expectError({}, -32600);
    await expectError({ jsonrpc: "1.0", id: 1, method: "ping" }, -32600);
    await expectError({ jsonrpc: "2.0", id: 1 }, -32600);
    await expectError({ jsonrpc: "2.0", id: null, method: "ping" }, -32600);
    await expectError({ jsonrpc: "2.0", id: { a: 1 }, method: "ping" }, -32600);
    await expectError({ jsonrpc: "2.0", id: 2, method: 5 }, -32600);
    await expectError([], -32600);
    await expectError({ jsonrpc: "2.0", id: 3, method: "ping", params: [1, 2] }, -32602, 3);
    await expectError({ jsonrpc: "2.0", id: 4, method: "initialize", params: {} }, -32602, 4);
    await expectError({ jsonrpc: "2.0", id: 5, method: "initialize", params: { protocolVersion: 20251125 } }, -32602, 5);
    await expectError({ jsonrpc: "2.0", id: 6, method: "__proto__" }, -32601, 6);
    await expectError({ jsonrpc: "2.0", id: 7, method: "resources/list" }, -32601, 7);
    await expectError({ jsonrpc: "2.0", id: "8", method: "tools/call", params: { name: "toString", arguments: {} } }, -32602, "8");
    await expectError(`{"jsonrpc":"2.0","id":9,"method":"ping","params":${"[".repeat(200000)}`, -32700);
    await expectError(`{"jsonrpc":"2.0","id":9,"method":"ping","params":${"[".repeat(500)}${"]".repeat(500)}}`, -32600);
    await expectError({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "verify_enclave", arguments: { request: { provider: "custom", evidence: JSON.parse(`${"{\"a\":".repeat(80)}1${"}".repeat(80)}`) } } } }, -32600);

    // Notifications and stray responses get no answer; the next request is answered.
    raw.send({ jsonrpc: "2.0", method: "notifications/initialized" });
    raw.send({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 1 } });
    raw.send({ jsonrpc: "2.0", method: "no/such/notification" });
    raw.send({ jsonrpc: "2.0", id: 99, result: {} });
    raw.send("");
    raw.send({ jsonrpc: "2.0", id: 10, method: "ping" });
    assert.deepEqual(await raw.next(), { jsonrpc: "2.0", id: 10, result: {} });

    const { code, stdout, stderr } = await raw.stop();
    assert.equal(code, 0, stderr);
    assert.equal(raw.pending(), 0, "nothing was written that was not asked for");
    for (const line of stdout.trimEnd().split("\n")) assert.equal(JSON.parse(line).jsonrpc, "2.0", "standard output carries only messages");
    assert.match(stderr, /tee-attest-mcp: serving on stdio/, "logs go to standard error");
  });

  test("a line over the size limit is refused and the next one is still read", async () => {
    const raw = rawStdio({ now: TDX_NOW });
    raw.send(`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"${"a".repeat(3 * 1024 * 1024)}"}}`);
    const refused = await raw.next();
    assert.equal(refused.error.code, -32600);
    assert.match(refused.error.message, /larger than/);
    raw.send({ jsonrpc: "2.0", id: 2, method: "ping" });
    assert.deepEqual(await raw.next(), { jsonrpc: "2.0", id: 2, result: {} });
    assert.equal((await raw.stop()).code, 0);
  });

  test("batches are taken where the agreed version has them, and nowhere else", async () => {
    const batch = [
      { jsonrpc: "2.0", id: "a", method: "ping" },
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", id: "b", method: "nope" },
      7,
    ];
    const old = rawStdio({ now: TDX_NOW });
    old.send(initialize("2025-03-26"));
    await old.next();
    old.send(batch);
    assert.deepEqual(await old.next(), [
      { jsonrpc: "2.0", id: "a", result: {} },
      { jsonrpc: "2.0", id: "b", error: { code: -32601, message: "method not found" } },
      { jsonrpc: "2.0", id: null, error: { code: -32600, message: "not a JSON-RPC 2.0 message" } },
    ]);
    old.send([initialize("2025-03-26", "again")]);
    const inBatch = await old.next();
    assert.equal(inBatch[0].error.code, -32600);
    assert.equal(inBatch[0].id, "again");
    old.send(Array.from({ length: 33 }, (_, id) => ({ jsonrpc: "2.0", id, method: "ping" })));
    assert.equal((await old.next()).error.code, -32600);
    old.send([{ jsonrpc: "2.0", method: "notifications/initialized" }]);
    old.send({ jsonrpc: "2.0", id: "after", method: "ping" });
    assert.equal((await old.next()).id, "after", "a batch of notifications gets no answer");
    assert.equal((await old.stop()).code, 0);

    const current = rawStdio({ now: TDX_NOW });
    current.send(initialize("2025-06-18"));
    await current.next();
    current.send(batch);
    const refused = await current.next();
    assert.equal(Array.isArray(refused), false);
    assert.equal(refused.error.code, -32600);
    assert.match(refused.error.message, /no batches/);
    assert.equal((await current.stop()).code, 0);
  });

  test("a last line without a line break is still answered before the server ends", async () => {
    const raw = rawStdio({ now: TDX_NOW });
    raw.child.stdin.write("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}");
    const { code, stdout } = await raw.stop();
    assert.equal(code, 0);
    assert.deepEqual(JSON.parse(stdout), { jsonrpc: "2.0", id: 1, result: {} });
  });
});
