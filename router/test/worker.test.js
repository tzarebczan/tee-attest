// worker.js under workerd, the runtime of Cloudflare Workers, started by Miniflare.
//
// The Worker's outbound requests are answered by this process from the fixtures, so the
// entry runs unchanged and nothing leaves the machine. The Worker has its own clock (today's
// date): the genuine Milan report verifies while AMD's certificate for it is valid.

import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, relative, resolve } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { Engine } from "@tzarebczan/tee-attest-wasm";
import { generateReceiptKey, verifyReceipt } from "../src/index.js";
import { fakeVendors, milan, urls, vector } from "./helpers.js";
import { checkBytes, checkCold, checkRejected, crl, rawPath, rawVendors, targets } from "./raw-cases.js";

const here = dirname(fileURLToPath(import.meta.url));
const root = realpathSync(resolve(here, "../.."));
const require = createRequire(import.meta.url);

/**
 * The modules of a Worker, as wrangler would upload them: every file the entry imports, named
 * by its path in the repository. workerd resolves an import against the importer's name, so
 * relative imports work as written; a package name is rewritten to the path it resolves to.
 */
function collectModules(entry) {
  const modules = new Map();
  const visit = (file) => {
    const name = relative(root, file);
    if (modules.has(name)) return name;
    if (file.endsWith(".wasm")) {
      modules.set(name, { type: "wasm", contents: new Uint8Array(readFileSync(file)) });
      return name;
    }
    const module = { type: "esm", contents: "" };
    modules.set(name, module);
    module.contents = readFileSync(file, "utf8").replace(/(\bfrom\s+)(["'])([^"']+)\2/g, (whole, from, quote, specifier) => {
      if (specifier.startsWith("node:")) return whole;
      const target = specifier.startsWith(".") ? resolve(dirname(file), specifier) : realpathSync(fileURLToPath(import.meta.resolve(specifier, `file://${file}`)));
      let path = relative(dirname(name), visit(realpathSync(target)));
      if (!path.startsWith(".")) path = `./${path}`;
      return `${from}${quote}${path}${quote}`;
    });
    return name;
  };
  const main = visit(realpathSync(entry));
  return { mainModule: main, modulesRoot: root, modules: Object.fromEntries(modules) };
}

let Miniflare;
try {
  ({ Miniflare } = await import("miniflare"));
} catch {
  // Not installed: the tests below are skipped and say so.
}
const workerd = Miniflare && existsSync(dirname(require.resolve("miniflare/package.json")));
const skip = workerd ? false : "miniflare is not installed (pnpm install)";

const vendors = fakeVendors();
let mf;
let key;

before(async () => {
  if (skip) return;
  key = await generateReceiptKey();
  mf = worker(vendors);
  await mf.ready;
});

function worker(vendors, resourcePersistencePath) {
  return new Miniflare({
    resourcePersistencePath,
    workers: [
      {
        config: {
          name: "tee-attest-router",
          compatibilityDate: "2026-12-01",
          manifest: collectModules(resolve(here, "../worker.js")),
          env: {
            RECEIPT_KEY: { type: "text", value: JSON.stringify(key.privateJwk) },
            RECEIPT_ISSUER: { type: "text", value: "worker-under-test" },
            ALLOW_ORIGIN: { type: "text", value: "https://app.example" },
            COLLATERAL: { type: "kv", id: "collateral" },
          },
        },
        // Every request the Worker sends out arrives here instead of on the network.
        dev: {
          outboundService: {
            type: "fetcher",
            handler: async (request) => {
              const answer = await vendors.fetch(request.url, { method: request.method });
              return new Response(await answer.arrayBuffer(), { status: answer.status, headers: answer.headers });
            },
          },
        },
      },
    ],
  });
}

after(async () => {
  await mf?.dispose();
});

const post = (path, body) => mf.dispatchFetch(`https://router.example${path}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

test("workerd: the entry imports only what a Worker can load", { skip }, () => {
  const { mainModule, modules } = collectModules(resolve(here, "../worker.js"));
  const names = Object.keys(modules).sort();
  assert.equal(mainModule, "router/worker.js");
  assert.ok(names.includes("wasm/js/workerd.js") && names.includes("wasm/pkg/tee_attest.wasm"), names.join(", "));
  // No file under bin/ (the Node server) and no test file is part of the Worker.
  assert.ok(names.every((name) => /^(router\/worker\.js|router\/src\/[a-z]+\.js|wasm\/js\/[a-z]+\.js|wasm\/pkg\/tee_attest\.wasm)$/.test(name)), names.join(", "));
  assert.equal(Object.values(modules).filter((module) => module.type === "wasm").length, 1);
});

test("workerd: health, providers and the configured origin", { skip }, async () => {
  const health = await mf.dispatchFetch("https://router.example/healthz");
  assert.equal(health.status, 200);
  assert.equal(health.headers.get("content-type"), "application/json");
  assert.equal(health.headers.get("access-control-allow-origin"), "https://app.example");
  const body = await health.json();
  assert.equal(body.ok, true);
  assert.equal(body.engine.name, "tee-attest-core");
  const providers = await (await mf.dispatchFetch("https://router.example/v1/providers")).json();
  assert.ok(providers.providers.some((provider) => provider.id === "gcp-cvm"));
  assert.equal((await mf.dispatchFetch("https://router.example/nowhere")).status, 404);
});

test("workerd: a genuine Milan report is verified, its certificates fetched once and then served from KV", { skip }, async () => {
  const first = await post("/v1/verify", { request: milan.request, receipt: true });
  assert.equal(first.status, 200);
  const answer = await first.json();
  assert.equal(answer.verdict.ok, true, JSON.stringify(answer.verdict.checks ?? answer.verdict.error));
  assert.equal(answer.verdict.trust_anchors, "production");
  assert.equal(answer.verdict.facts.product, "Milan");
  assert.equal(answer.collateral, "fetched");
  assert.deepEqual(vendors.requests, [urls.vcek.Milan, urls.chain.Milan]);
  assert.ok(vendors.inits.every((init) => init.method === "GET"));

  // The receipt was signed inside the Worker with WebCrypto, and checks out here.
  const keys = await (await mf.dispatchFetch("https://router.example/v1/keys")).json();
  assert.deepEqual(keys, { keys: [key.publicJwk] });
  const payload = await verifyReceipt(answer.receipt, keys, { request: milan.request });
  assert.deepEqual([payload.ok, payload.iss, payload.hardware], [true, "worker-under-test", "sev-snp"]);

  const second = await (await post("/v1/verify", { request: milan.request })).json();
  assert.equal(second.verdict.ok, true);
  assert.equal(second.collateral, "cache");
  assert.equal(vendors.requests.length, 2);
  const kv = await mf.getKVNamespace("COLLATERAL");
  assert.deepEqual((await kv.list()).keys.map((entry) => entry.name).sort(), [urls.chain.Milan, urls.vcek.Milan].sort());
});

test("workerd: tampered evidence is rejected, and a request cannot set the time", { skip }, async () => {
  const tampered = vector("snp.json", "real-milan-tampered-measurement");
  const rejected = await (await post("/v1/verify", { request: tampered.request })).json();
  assert.equal(rejected.verdict.ok, false);
  assert.equal(rejected.verdict.result, "attestation_rejected");
  const refused = await post("/v1/verify", { request: milan.request, now: milan.host.now });
  assert.equal(refused.status, 400);
  assert.equal((await refused.json()).error.code, "unsupported_request");
  const tooLarge = await post("/v1/verify", { request: milan.request, pad: "x".repeat(2 * 1024 * 1024) });
  assert.equal(tooLarge.status, 413);
});

test("workerd: a redirect from a vendor is not followed", { skip }, async () => {
  const genoa = vector("snp.json", "synthetic-genoa-vcek");
  // A version 5 report names its product, so its needs are one VCEK address and one chain.
  const evidence = { provider: genoa.request.provider, evidence: { snp: { report: genoa.request.evidence.snp.report } } };
  const vcek = (await Engine.load()).inspect(evidence).needs.find((need) => need.kind === "amd-kds-vcek").url;
  vendors.answers.set(vcek, () => new Response(null, { status: 302, headers: { location: urls.vcek.Milan } }));
  const before = vendors.requests.length;
  const answer = await post("/v1/collateral", { request: evidence });
  assert.equal(answer.status, 503);
  assert.equal((await answer.json()).error.collateral_error.code, "upstream");
  assert.deepEqual(vendors.requests.slice(before), [vcek]);
});

test("workerd: requests at the same time share one upstream request across request contexts", { skip }, async () => {
  // The quote's Intel collateral is not in the cache yet: 20 requests need the same four answers.
  const tdx = vector("tdx.json", "real-tdx-collateral-missing");
  const before = vendors.requests.length;
  const answers = await Promise.all(Array.from({ length: 20 }, () => post("/v1/collateral", { request: { provider: tdx.request.provider, evidence: tdx.request.evidence } }).then((response) => response.json())));
  for (const answer of answers) assert.equal(typeof answer.collateral?.tdx?.tcb_info, "string", JSON.stringify(answer).slice(0, 300));
  assert.equal(vendors.requests.length - before, 4);
  for (const url of Object.values(urls.intel)) assert.equal(vendors.count(url), 1, url);
});

test("workerd: raw GET rejects invalid targets, coalesces 50 calls and retains bytes and issuer chains across a KV restart", { skip }, async (t) => {
  const dir = mkdtempSync(resolve(tmpdir(), "router-kv-"));
  const upstream = rawVendors();
  let runtime = worker(upstream, dir);
  t.after(async () => {
    await runtime.dispose();
    rmSync(dir, { recursive: true, force: true });
  });
  const get = (path) => runtime.dispatchFetch("https://router.example" + path);
  const origin = "https://app.example";
  await checkRejected(get, upstream);
  await checkCold(get, upstream, origin);
  const counts = (await (await get("/v1/stats")).json()).collateral;
  assert.ok(counts.coalesced > 0);
  assert.equal(counts.misses, targets.length);
  await runtime.dispose();
  runtime = worker(upstream, dir);
  for (const url of targets) await checkBytes(await get(rawPath(url)), upstream.answers.get(url)(), origin);
  assert.equal(upstream.requests.length, targets.length);
  assert.equal((await (await get("/v1/stats")).json()).collateral.hits, targets.length);

  const kv = await runtime.getKVNamespace("COLLATERAL");
  const poison = urls.chain.Genoa;
  upstream.answers.set(poison, () => new Response("<html>not collateral</html>"));
  for (let i = 0; i < 2; i++) assert.equal((await get(rawPath(poison))).status, 502);
  assert.equal(upstream.count(poison), 2);
  const { keys } = await kv.list();
  assert.equal(keys.length, targets.length);

  // Age the CRL in KV without sleeping through the five-minute fresh window.
  const good = upstream.answers.get(crl);
  const body = Buffer.from(await good().arrayBuffer()).toString("base64");
  for (const { name } of keys) {
    const entry = JSON.parse(await kv.get(name));
    if (entry.body === body) await kv.put(name, JSON.stringify({ ...entry, expires: Math.floor(Date.now() / 1000) - 1 }));
  }
  upstream.answers.set(crl, () => new Response(null, { status: 429, headers: { "retry-after": "120" } }));
  for (let i = 0; i < 2; i++) {
    const response = await get(rawPath(crl));
    await checkBytes(response, good(), origin);
    assert.equal(response.headers.get("cache-control"), "no-store");
  }
  const limited = await get(rawPath(urls.chain.Turin));
  assert.equal(limited.status, 503);
  assert.ok(Number(limited.headers.get("retry-after")) > 0);
  assert.equal(upstream.count(crl), 2);
  assert.equal(upstream.count(urls.chain.Turin), 0);
});
