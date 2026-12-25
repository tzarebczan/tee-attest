// The HTTP surface: what is refused, how, and what never comes back in an answer.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { Engine } from "@tzarebczan/tee-attest-wasm";
import { listen } from "../bin/node.mjs";
import { createCollateralSource, createRouter, generateReceiptKey, verifyReceipt } from "../src/index.js";
import { call, clockAt, fakeVendors, milan, MILAN_NOW, vector } from "./helpers.js";

const engine = await Engine.load();
const good = vector("snp.json", "real-milan-vcek");

function routerWithVendors(options = {}) {
  const vendors = fakeVendors();
  const clock = clockAt(MILAN_NOW);
  return { vendors, router: createRouter({ engine, now: clock, collateral: createCollateralSource({ fetch: vendors.fetch, now: clock }), ...options }) };
}

const isJsonNoStore = (answer) => answer.headers.get("content-type") === "application/json" && answer.headers.get("cache-control") === "no-store";

test("a body that is not the JSON this path takes is 400 unsupported_request", async () => {
  const { router, vendors } = routerWithVendors();
  const bodies = [
    ["not JSON", "verify this please"],
    ["empty", ""],
    ["an array", [{ request: good.request }]],
    ["a string", JSON.stringify("request")],
    ["null", "null"],
    ["no request", {}],
    ["request is a string", { request: "gcp-cvm" }],
    ["request is an array", { request: [good.request] }],
    ["request is null", { request: null }],
    ["an unknown field", { request: good.request, verified: true }],
    ["a misspelt field", { request: good.request, reciept: true }],
    ["receipt is not a boolean", { request: good.request, receipt: 1 }],
    ["not UTF-8", new Uint8Array([0x7b, 0x22, 0xff, 0xfe, 0x22, 0x7d])],
    ["nested too deeply", `{"request":${"[".repeat(5000)}${"]".repeat(5000)}}`],
    ["an object nested too deeply", `{"request":{"evidence":${'{"a":'.repeat(200)}1${"}".repeat(200)}}}`],
  ];
  for (const [what, body] of bodies) {
    const answer = await call(router, "/v1/verify", body);
    assert.equal(answer.status, 400, what);
    assert.equal(answer.body.error.code, "unsupported_request", what);
    assert.equal(typeof answer.body.error.message, "string", what);
    assert.deepEqual(Object.keys(answer.body), ["error"], what);
    assert.ok(isJsonNoStore(answer), what);
  }
  assert.deepEqual(vendors.requests, []);
  assert.deepEqual(Object.values(router.stats().verdicts), [0, 0, 0, 0, 0, 0, 0, 0]);
});

test("a body that tries to set the time, the trust anchors or the providers is refused", async () => {
  const synthetic = vector("snp.json", "synthetic-milan-vcek");
  const { router } = routerWithVendors();
  // The evidence of a private PKI, with the host that would accept it sent along in every place a caller might try.
  for (const [field, value] of [
    ["host", synthetic.host],
    ["now", synthetic.host.now],
    ["anchors", synthetic.host.anchors],
    ["providers", [{ id: "mine", hardware: ["sev-snp"], binding: "raw" }]],
  ]) {
    const answer = await call(router, "/v1/verify", { request: synthetic.request, [field]: value });
    assert.equal(answer.status, 400, field);
    assert.equal(answer.body.error.code, "unsupported_request", field);
    assert.match(answer.body.error.message, new RegExp(`^${field} is not taken from a request`), field);
    assert.equal(answer.body.verdict, undefined, field);
    const forCollateral = await call(router, "/v1/collateral", { request: { provider: synthetic.request.provider, evidence: synthetic.request.evidence }, [field]: value });
    assert.equal(forCollateral.status, 400, field);
  }
  // Inside the request the engine refuses them itself: an answer, and not an ok one.
  for (const [field, value] of [
    ["host", synthetic.host],
    ["now", synthetic.host.now],
    ["anchors", synthetic.host.anchors],
  ]) {
    const answer = await call(router, "/v1/verify", { request: { ...synthetic.request, [field]: value } });
    assert.equal(answer.status, 200, field);
    assert.equal(answer.body.verdict.result, "unsupported_request", field);
    assert.equal(answer.body.verdict.ok, false, field);
  }
  // Without them the request is judged under the vendors' roots, where a private PKI is nothing.
  const plain = await call(router, "/v1/verify", { request: synthetic.request });
  assert.equal(plain.body.verdict.ok, false);
  assert.equal(plain.body.verdict.result, "attestation_rejected");
  // Query parameters and headers are not read either.
  const request = new Request(`https://router.test/v1/verify?now=${synthetic.host.now}&anchors=x`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-now": String(synthetic.host.now), "x-anchors": JSON.stringify(synthetic.host.anchors) },
    body: JSON.stringify({ request: synthetic.request }),
  });
  assert.equal((await (await router.fetch(request)).json()).verdict.ok, false);
});

test("a body over the limit is 413, and the reading stops at the limit", async () => {
  const { router } = routerWithVendors({ maxBodyBytes: 64 * 1024 });
  const declared = await call(router, "/v1/verify", JSON.stringify({ request: good.request, pad: "x".repeat(70_000) }));
  assert.equal(declared.status, 413);
  assert.equal(declared.body.error.code, "unsupported_request");
  assert.ok(isJsonNoStore(declared));

  // No content-length: a stream that would go on for 64 MB is cancelled after the limit.
  let pulled = 0;
  let cancelled = false;
  const endless = new ReadableStream({
    pull(controller) {
      pulled++;
      if (pulled > 4096) controller.close();
      else controller.enqueue(new Uint8Array(16 * 1024).fill(0x20));
    },
    cancel() {
      cancelled = true;
    },
  });
  const streamed = await router.fetch(new Request("https://router.test/v1/verify", { method: "POST", body: endless, duplex: "half" }));
  assert.equal(streamed.status, 413);
  assert.equal(cancelled, true);
  assert.ok(pulled <= 8, `read ${pulled} chunks of 16 KiB against a limit of 64 KiB`);

  const lying = await router.fetch(new Request("https://router.test/v1/verify", { method: "POST", headers: { "content-length": "many" }, body: "{}" }));
  assert.equal(lying.status, 400);

  // The default limit is 2 MiB.
  const standard = routerWithVendors().router;
  assert.equal((await call(standard, "/v1/verify", JSON.stringify({ request: good.request, pad: "x".repeat(2 * 1024 * 1024) }))).status, 413);
  assert.equal((await call(standard, "/v1/verify", JSON.stringify({ request: good.request, pad: "x".repeat(1024 * 1024) }))).status, 400);
});

test("wrong method is 405 with Allow, unknown path is 404, all of it JSON", async () => {
  const { router } = routerWithVendors();
  for (const [path, method, allow] of [
    ["/v1/verify", "GET", "POST, OPTIONS"],
    ["/v1/verify", "PUT", "POST, OPTIONS"],
    ["/v1/verify", "DELETE", "POST, OPTIONS"],
    ["/v1/collateral", "PUT", "GET, POST, OPTIONS"],
    ["/v1/providers", "POST", "GET, OPTIONS"],
    ["/v1/keys", "POST", "GET, OPTIONS"],
    ["/v1/stats", "DELETE", "GET, OPTIONS"],
    ["/healthz", "POST", "GET, OPTIONS"],
  ]) {
    const answer = await call(router, path, method === "GET" || method === "DELETE" ? undefined : "{}", { method });
    assert.equal(answer.status, 405, `${method} ${path}`);
    assert.equal(answer.headers.get("allow"), allow, `${method} ${path}`);
    assert.equal(answer.body.error.code, "method_not_allowed");
    assert.ok(isJsonNoStore(answer));
  }
  for (const path of ["/", "/v1", "/v1/verify/", "/v1/Verify", "/v2/verify", "/v1/verify/../keys/x", "/constructor", "/__proto__", "/toString"]) {
    const answer = await call(router, path);
    assert.equal(answer.status, 404, path);
    assert.equal(answer.body.error.code, "not_found", path);
    assert.ok(isJsonNoStore(answer), path);
  }
});

test("every answer is JSON with no-store, and the read-only routes say what they should", async () => {
  const key = await generateReceiptKey();
  const { router } = routerWithVendors({ receipts: key });
  const health = await call(router, "/healthz");
  assert.equal(health.status, 200);
  assert.deepEqual(health.body, { ok: true, engine: engine.version().engine });
  const providers = await call(router, "/v1/providers");
  assert.deepEqual(providers.body, { providers: engine.providers() });
  assert.ok(providers.body.providers.some((p) => p.id === "custom" && p.builtin === true));
  const keys = await call(router, "/v1/keys");
  assert.deepEqual(keys.body, { keys: [key.publicJwk] });
  const stats = await call(router, "/v1/stats");
  assert.deepEqual(Object.keys(stats.body).sort(), ["collateral", "verdicts"]);
  assert.deepEqual(Object.keys(stats.body.collateral).sort(), ["coalesced", "cooldown_fast_fails", "hits", "misses", "rate_limited", "store_errors", "upstream_errors", "upstream_requests"]);
  const verdict = await call(router, "/v1/verify", { request: good.request });
  const rejected = await call(router, "/v1/verify", { request: vector("snp.json", "real-milan-tampered-signature").request });
  assert.equal(rejected.status, 200);
  assert.equal(rejected.body.verdict.ok, false);
  for (const answer of [health, providers, keys, stats, verdict, rejected]) {
    assert.ok(isJsonNoStore(answer));
    assert.equal(answer.headers.get("access-control-allow-origin"), "*");
    assert.equal(answer.headers.get("x-content-type-options"), "nosniff");
  }
  assert.deepEqual(router.stats().verdicts, { ok: 1, attestation_rejected: 1, measurements_changed: 0, workload_digest_missing: 0, workload_digest_mismatch: 0, evidence_malformed: 0, unsupported_request: 0, verifier_unavailable: 0 });

  // A router's own registrations are listed after the built-in providers.
  const acme = vector("providers.json", "registered-provider-listed").input.host;
  const registered = createRouter({ engine, host: { anchors: acme.anchors, providers: acme.providers }, now: () => acme.now });
  const listed = (await call(registered, "/v1/providers")).body.providers;
  assert.deepEqual([listed.at(-1).id, listed.at(-1).builtin], ["acme-cloud", false]);
});

test("CORS: preflight is answered and the allowed origin is the operator's choice", async () => {
  const { router } = routerWithVendors();
  const preflight = await router.fetch(
    new Request("https://router.test/v1/verify", { method: "OPTIONS", headers: { origin: "https://app.example", "access-control-request-method": "POST", "access-control-request-headers": "content-type" } }),
  );
  assert.equal(preflight.status, 204);
  assert.equal(await preflight.text(), "");
  assert.equal(preflight.headers.get("access-control-allow-origin"), "*");
  assert.equal(preflight.headers.get("access-control-allow-methods"), "POST, OPTIONS");
  assert.equal(preflight.headers.get("access-control-allow-headers"), "content-type");
  assert.equal(preflight.headers.get("access-control-allow-credentials"), null);
  assert.equal((await router.fetch(new Request("https://router.test/nowhere", { method: "OPTIONS" }))).status, 404);

  const pinned = routerWithVendors({ allowOrigin: "https://app.example" }).router;
  assert.equal((await call(pinned, "/healthz")).headers.get("access-control-allow-origin"), "https://app.example");
  assert.equal((await call(pinned, "/v1/verify", "nope")).headers.get("access-control-allow-origin"), "https://app.example");
  const closed = routerWithVendors({ allowOrigin: null }).router;
  assert.equal((await call(closed, "/healthz")).headers.get("access-control-allow-origin"), null);
  assert.equal((await closed.fetch(new Request("https://router.test/v1/verify", { method: "OPTIONS" }))).headers.get("access-control-allow-origin"), null);
});

test("an error never repeats the request or shows a stack", async () => {
  const marker = "MARKER-7f3a-secret-in-request";
  const { router } = routerWithVendors();
  const answers = [
    await call(router, "/v1/verify", `{"request": ${marker}`),
    await call(router, "/v1/verify", { request: good.request, [marker]: 1 }),
    await call(router, "/v1/verify", { [marker]: marker }),
    await call(router, "/v1/collateral", { request: { provider: "gcp-cvm", evidence: {}, [marker]: marker } }),
    await call(router, `/${marker}`),
    await call(router, "/v1/verify", marker, { method: "PUT" }),
  ];
  for (const answer of answers) {
    assert.ok(answer.status >= 400 && answer.status < 500);
    assert.ok(!answer.raw.includes(marker), answer.raw);
    assert.ok(!/\bat .+:\d+:\d+/.test(answer.raw), answer.raw);
  }

  // A router that breaks inside answers 500 with nothing of the cause; the operator's log gets it.
  const seen = [];
  const broken = createRouter({ engine, now: () => Number.NaN, onError: (error) => seen.push(error) });
  const failed = await call(broken, "/v1/verify", { request: { ...good.request, note: marker } });
  assert.equal(failed.status, 500);
  assert.deepEqual(failed.body, { error: { code: "internal_error", message: "the router could not answer" } });
  assert.ok(isJsonNoStore(failed));
  assert.equal(seen.length, 1);
  assert.ok(seen[0] instanceof TypeError);
});

test("an engine that fails is 503, never a verdict that is ok", async () => {
  const { trappingModule } = await import("../../wasm/test/vector-check.js");
  // A stand-in with the engine's interface whose every call traps.
  const trapping = { verify: (request, host) => Engine.fromModule(trappingModule()).verify(request, host) };
  const router = createRouter({ engine: trapping, now: clockAt(MILAN_NOW) });
  const answer = await call(router, "/v1/verify", { request: good.request });
  assert.equal(answer.status, 503);
  assert.equal(answer.body.verdict.ok, false);
  assert.equal(answer.body.verdict.result, "verifier_unavailable");
  assert.ok(answer.headers.get("retry-after"));
});

test("the Node server: the same handler over a real socket, bound to this machine only", async () => {
  const { router, vendors } = routerWithVendors({ maxBodyBytes: 256 * 1024, receipts: await generateReceiptKey() });
  const server = await listen(router.fetch);
  try {
    assert.match(server.url, /^http:\/\/127\.0\.0\.1:\d+$/);
    assert.equal(server.server.address().address, "127.0.0.1");
    const health = await fetch(`${server.url}/healthz`);
    assert.equal(health.status, 200);
    assert.equal(health.headers.get("content-type"), "application/json");
    assert.equal((await health.json()).ok, true);

    const verify = await fetch(`${server.url}/v1/verify`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ request: milan.request, receipt: true }) });
    assert.equal(verify.status, 200);
    const answer = await verify.json();
    assert.equal(answer.verdict.ok, true);
    assert.equal(answer.collateral, "fetched");
    assert.equal(vendors.requests.length, 2);
    const keys = await (await fetch(`${server.url}/v1/keys`)).json();
    assert.equal((await verifyReceipt(answer.receipt, keys, { now: MILAN_NOW, request: milan.request })).ok, true);

    const preflight = await fetch(`${server.url}/v1/verify`, { method: "OPTIONS" });
    assert.equal(preflight.status, 204);
    assert.equal((await fetch(`${server.url}/v1/verify`, { method: "POST", body: "not json" })).status, 400);
    assert.equal((await fetch(`${server.url}/nowhere`)).status, 404);
    const tooLarge = await fetch(`${server.url}/v1/verify`, { method: "POST", body: JSON.stringify({ request: good.request, pad: "x".repeat(300_000) }) });
    assert.equal(tooLarge.status, 413);
    assert.equal((await tooLarge.json()).error.code, "unsupported_request");
    // Still serving after a refused body.
    assert.equal((await fetch(`${server.url}/healthz`)).status, 200);
  } finally {
    await server.close();
  }
  await assert.rejects(fetch(`${server.url}/healthz`));
});

test("bin/serve.mjs starts, answers, signs with the key from its environment and stops on SIGTERM", async () => {
  const key = await generateReceiptKey();
  const child = spawn(process.execPath, [fileURLToPath(new URL("../bin/serve.mjs", import.meta.url)), "--port", "0", "--pool", "1"], {
    env: { PATH: process.env.PATH, TEE_ATTEST_RECEIPT_KEY: JSON.stringify(key.privateJwk), TEE_ATTEST_RECEIPT_ISSUER: "test-router" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let log = "";
  const exited = once(child, "exit");
  try {
    const url = await new Promise((resolve, reject) => {
      child.stderr.setEncoding("utf8").on("data", (chunk) => {
        log += chunk;
        const found = /listening on (http:\/\/127\.0\.0\.1:\d+)/.exec(log);
        if (found) resolve(found[1]);
      });
      child.once("exit", (code) => reject(new Error(`the server exited with ${code}: ${log}`)));
    });
    assert.deepEqual(await (await fetch(`${url}/healthz`)).json(), { ok: true, engine: engine.version().engine });
    assert.deepEqual(await (await fetch(`${url}/v1/keys`)).json(), { keys: [key.publicJwk] });
    assert.ok(!log.includes(key.privateJwk.d));

    // A genuine document from 2022, judged at this machine's time: its certificates ran out
    // long ago, and nothing in a request can turn the server's clock back.
    const nitro = vector("nitro.json", "real-nitro-nonce");
    const response = await fetch(`${url}/v1/verify`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ request: nitro.request, receipt: true }) });
    assert.equal(response.status, 200);
    const answer = await response.json();
    assert.equal(answer.verdict.result, "attestation_rejected");
    assert.deepEqual(answer.verdict.checks.map((c) => [c.name, c.ok]), [["quote", false]]);
    const payload = await verifyReceipt(answer.receipt, key.publicJwk);
    assert.deepEqual([payload.ok, payload.iss], [false, "test-router"]);
    const withTime = await fetch(`${url}/v1/verify`, { method: "POST", body: JSON.stringify({ request: nitro.request, now: nitro.host.now }) });
    assert.equal(withTime.status, 400);
  } finally {
    child.kill("SIGTERM");
  }
  const [code, signal] = await exited;
  assert.deepEqual([code, signal], [0, null], log);
  assert.match(log, /SIGTERM: finishing the requests under way/);
});

test("bin/serve.mjs refuses to start with a bad key or bad providers", async () => {
  const run = async (env) => {
    const child = spawn(process.execPath, [fileURLToPath(new URL("../bin/serve.mjs", import.meta.url)), "--port", "0", "--pool", "0"], { env: { PATH: process.env.PATH, ...env }, stdio: ["ignore", "ignore", "pipe"] });
    let log = "";
    child.stderr.setEncoding("utf8").on("data", (chunk) => (log += chunk));
    const [code] = await once(child, "exit");
    return { code, log };
  };
  const badKey = await run({ TEE_ATTEST_RECEIPT_KEY: '{"kty":"OKP","crv":"Ed25519","x":"AAAA","d":"BBBB"}' });
  assert.equal(badKey.code, 2);
  assert.ok(!badKey.log.includes("BBBB"));
  const shadowing = await run({ TEE_ATTEST_PROVIDERS: JSON.stringify([{ id: "near", hardware: ["sev-snp"], binding: "raw" }]) });
  assert.equal(shadowing.code, 2);
  assert.match(shadowing.log, /already registered/);
  assert.equal((await run({ TEE_ATTEST_ANCHORS: "{not json" })).code, 2);
});
