import assert from "node:assert/strict";
import { test } from "node:test";
import { Engine } from "@tzarebczan/tee-attest-wasm";
import { createCollateralSource, createRouter } from "../src/index.js";
import { clockAt, intelAnswers, mapStore, milan, TDX_NOW, urls } from "./helpers.js";
import { checkBytes, checkCold, checkRejected, crl, issuer, rawPath, rawVendors, targets } from "./raw-cases.js";

const engine = await Engine.load();
function setup(options = {}) {
  const vendors = rawVendors();
  const now = clockAt(TDX_NOW);
  const store = mapStore();
  const start = () => {
    const collateral = createCollateralSource({ fetch: vendors.fetch, now, store });
    const router = createRouter({ engine, collateral, now, ...options });
    return (path, init) => router.fetch(new Request("https://router.example" + path, init));
  };
  const get = start();
  return { vendors, now, store, start, get, raw: (url) => get(rawPath(url)), stats: async () => (await (await get("/v1/stats")).json()).collateral };
}

test("raw GET: exact bytes, safe headers, 50 cold callers, canonical keys and persistent hits", async () => {
  const { get, vendors, start, stats, store } = setup();
  await checkCold(get, vendors, "*");
  assert.ok(vendors.inits.every((init) => init.redirect === "manual" && init.method === "GET" && !init.headers));
  assert.equal(store.entries.size, targets.length);
  const counts = await stats();
  assert.equal(counts.misses, targets.length);
  assert.ok(counts.coalesced > 0);
  assert.ok(counts.hits >= targets.length);
  assert.equal(counts.upstream_requests["kdsintf.amd.com"], 6);
  const restart = start();
  for (const url of targets) await checkBytes(await restart(rawPath(url)), vendors.answers.get(url)(), "*");
  assert.equal(vendors.requests.length, targets.length);
});

test("raw GET: a second cold caller joins the pending store lookup", async () => {
  const { raw, store, vendors, stats } = setup();
  const started = Promise.withResolvers();
  const lookup = Promise.withResolvers();
  let reads = 0;
  store.get = () => {
    if (++reads > 1) return undefined;
    started.resolve();
    return lookup.promise;
  };
  const first = raw(crl);
  await started.promise;
  const second = raw(crl);
  const during = await stats();
  lookup.resolve(undefined);
  for (const response of await Promise.all([first, second])) await checkBytes(response, vendors.answers.get(crl)(), "*");
  assert.equal(during.coalesced, 1);
  assert.equal(reads, 1);
  assert.equal(vendors.count(crl), 1);
});

test("raw GET: equivalent Intel hex values share a flight and a persistent cache entry", async () => {
  const { raw, vendors, store, start } = setup();
  const tcb = new URL(urls.intel.tcb_info);
  tcb.searchParams.set("fmspc", "00806f050000");
  vendors.answers.set(tcb.href, vendors.answers.get(urls.intel.tcb_info));
  const pck = new URL(targets.find((url) => url.includes("/pckcert?")));
  const certificate = vendors.answers.get(pck.href);
  pck.searchParams.set("cpusvn", "ab".repeat(16));
  pck.searchParams.set("pcesvn", "00ef");
  pck.searchParams.set("pceid", "00cd");
  vendors.answers.set(pck.href, certificate);
  for (const url of [tcb, pck]) {
    const upper = new URL(url);
    for (const [name, value] of url.searchParams) upper.searchParams.set(name, value.toUpperCase());
    const expected = vendors.answers.get(url.href);
    for (const response of await Promise.all([raw(upper.href), raw(url.href)])) await checkBytes(response, expected(), "*");
    await checkBytes(await start()(rawPath(upper.href)), expected(), "*");
  }
  assert.deepEqual(vendors.requests, [tcb.href, pck.href]);
  assert.equal(store.entries.size, 2);
});

test("raw GET: reject malformed, ambiguous and non-vendor addresses before any I/O", async () => {
  const { get, vendors, store } = setup();
  let reads = 0;
  store.get = () => { reads++; };
  await checkRejected(get, vendors);
  assert.equal(reads, 0);
});

test("raw GET: HTML, truncated, oversized, unsigned, missing issuer and redirected answers never enter the store", async () => {
  const { vendors, raw, store } = setup();
  const der = new Uint8Array(await vendors.answers.get(crl)().arrayBuffer());
  const headers = { "tcb-info-issuer-chain": issuer };
  const signed = await vendors.answers.get(urls.intel.tcb_info)().text();
  const cases = [
    [crl, "<html>oops</html>"], [crl, null], [crl, der.slice(0, -1)], [crl, new Uint8Array(512 * 1024 + 1)],
    [crl, der, { "content-length": String(der.length + 1) }],
    [urls.chain.Milan, "-----BEGIN CERTIFICATE-----\nabc"], [urls.chain.Milan, der],
    [urls.intel.tcb_info, "not JSON", headers], [urls.intel.tcb_info, '{"tcbInfo":{}}', headers],
    [urls.intel.tcb_info, signed], [urls.intel.pck_crl, der],
    [urls.intel.tcb_info, signed, { "tcb-info-issuer-chain": "%ff" }],
    [urls.intel.tcb_info, signed, { ...headers, "sgx-tcb-info-issuer-chain": "html" }],
    [urls.intel.tcb_info, signed.replace("2099-", "2020-"), headers],
    [urls.intel.tcb_info, signed.replace("2026-", "bad-"), headers],
    [urls.intel.tcb_info, signed.replace('"version":3', '"version":0'), headers],
    [urls.intel.tcb_info, signed.replace("abab", ""), headers],
    [crl, null, { location: urls.vcek.Milan }, 302],
  ];
  for (const [url, body, headers, status = 200] of cases) {
    vendors.answers.set(url, () => new Response(body, { status, headers }));
    const result = await raw(url);
    assert.equal(result.status, 502, url);
    assert.equal(result.headers.get("cache-control"), "no-store");
    assert.equal(store.entries.size, 0);
  }
  assert.equal(vendors.requests.length, cases.length);
});

test("raw GET: recheck KV bytes and sanitize stored headers, even with CORS disabled", async () => {
  const { raw, vendors, store } = setup({ allowOrigin: null });
  await raw(crl);
  const [[key, value]] = store.entries;
  const record = JSON.parse(value);
  record.headers = { "set-cookie": "ignore", "content-type": "text/html" };
  store.set(key, JSON.stringify(record));
  const cached = await raw(crl);
  assert.equal(cached.headers.get("content-type"), "application/octet-stream");
  assert.equal(cached.headers.has("set-cookie"), false);
  assert.equal(cached.headers.has("access-control-allow-origin"), false);
  store.set(key, JSON.stringify({ ...record, body: btoa("<html>") }));
  await checkBytes(await raw(crl), vendors.answers.get(crl)(), null);
  assert.equal(vendors.count(crl), 2);
});

for (const status of [429, 500]) {
  test(`raw GET: HTTP ${status} serves stale CRLs and starts a cooldown across AMD URLs and POST`, async () => {
    const { vendors, raw, now, stats, get } = setup();
    const good = vendors.answers.get(crl);
    assert.equal((await raw(crl)).headers.get("cache-control"), "public, max-age=300");
    now.now += 299;
    assert.equal((await raw(crl)).headers.get("cache-control"), "public, max-age=1");
    now.now++;
    vendors.answers.set(crl, () => new Response(null, { status, headers: { "retry-after": "48" } }));
    for (const elapsed of [0, 8]) {
      now.now += elapsed;
      const stale = await raw(crl);
      await checkBytes(stale, good(), "*");
      assert.equal(stale.headers.get("cache-control"), "no-store");
    }
    const limited = await raw(urls.chain.Milan);
    assert.equal(limited.status, 503);
    assert.equal(limited.headers.get("retry-after"), "40");
    const { provider, evidence } = milan.request;
    assert.equal((await get("/v1/collateral", { method: "POST", body: JSON.stringify({ request: { provider, evidence } }) })).status, 503);
    assert.deepEqual(vendors.requests, [crl, crl]);
    assert.equal((await stats()).rate_limited, 1);
    assert.ok((await stats()).cooldown_fast_fails >= 3);
    assert.equal((await raw(urls.intel.tcb_info)).status, 200);
    now.now += 40;
    assert.equal((await raw(urls.chain.Milan)).headers.get("cache-control"), "public, max-age=86400");
    now.now += 3600;
    assert.equal((await raw(crl)).status, 503);
  });
}

test("raw GET: Intel nextUpdate bounds both freshness and fallback", async () => {
  const { vendors, raw, now } = setup();
  const url = urls.intel.tcb_info;
  const nextUpdate = new Date((now.now + 5) * 1000).toISOString();
  vendors.answers.set(url, () => Response.json({ tcbInfo: { version: 3, issueDate: "2026-01-01T00:00:00Z", nextUpdate }, signature: "ab".repeat(64) }, { headers: { "tcb-info-issuer-chain": issuer } }));
  assert.equal((await raw(url)).headers.get("cache-control"), "public, max-age=5");
  now.now += 5;
  vendors.answers.set(url, () => new Response(null, { status: 503 }));
  assert.equal((await raw(url)).status, 503);
});

test("raw GET: enforce fractional Intel nextUpdate after persistence", async (t) => {
  const url = urls.intel.tcb_info;
  const nextUpdate = "2026-12-24T12:00:00.500Z";
  const vendors = rawVendors();
  vendors.answers.set(url, () => Response.json({ tcbInfo: { version: 3, issueDate: "2026-01-01T00:00:00Z", nextUpdate }, signature: "ab".repeat(64) }, { headers: { "tcb-info-issuer-chain": issuer } }));
  let at;
  t.mock.method(Date, "now", () => at);
  for (const now of [undefined, () => at, () => at / 1000]) {
    at = Date.parse("2026-12-24T12:00:00.250Z");
    const store = mapStore();
    const save = store.set;
    store.set = (...args) => {
      save(...args);
      at = Date.parse("2026-12-24T12:00:00.750Z");
    };
    const collateral = createCollateralSource({ fetch: vendors.fetch, store, now });
    const router = createRouter({ engine, collateral });
    const response = await router.fetch(new Request("https://router.example" + rawPath(url)));
    assert.equal(store.entries.size, 1);
    assert.equal(response.status, 502);
    assert.equal(response.headers.get("cache-control"), "no-store");
  }
});

test("raw GET: reject Intel JSON that passes nextUpdate during a pending store write", async () => {
  const { vendors, raw, now, store } = setup();
  const url = urls.intel.tcb_info;
  const { tcbInfo } = await vendors.answers.get(url)().json();
  const deadline = Date.parse(tcbInfo.nextUpdate) / 1000;
  now.now = deadline - 1;
  const started = Promise.withResolvers();
  const finish = Promise.withResolvers();
  const save = store.set;
  store.set = async (...args) => {
    started.resolve();
    await finish.promise;
    save(...args);
  };
  const pending = raw(url);
  await started.promise;
  now.now = deadline + 1;
  finish.resolve();
  const response = await pending;
  assert.equal(response.status, 502);
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal(store.entries.size, 1);
});

test("raw GET: recorded PCS answers preserve original signed document bytes and encoded PEM chains", async () => {
  const { vendors, raw } = setup();
  for (const [url, answer] of Object.entries(intelAnswers())) {
    vendors.answers.set(url, answer);
    await checkBytes(await raw(url), answer(), "*");
    await checkBytes(await raw(url), answer(), "*");
    assert.equal(vendors.count(url), 1);
  }
});

test("raw GET: no source means no fetch, even for a valid address", async () => {
  const { raw } = setup({ collateral: undefined });
  assert.equal((await raw(crl)).status, 503);
  assert.equal((await raw("https://example.org/")).status, 400);
});
