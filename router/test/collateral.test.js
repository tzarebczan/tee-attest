import assert from "node:assert/strict";
import { test } from "node:test";
import { Engine } from "@tzarebczan/tee-attest-wasm";
import { CollateralError, createCollateralSource, createMemoryStore, VENDOR_HOSTS } from "../src/index.js";
import { clockAt, fakeVendors, fixture, hex, intel, intelAnswers, mapStore, milan, MILAN_NOW, pemToDer, tdx, TDX_NOW, urls, vector } from "./helpers.js";

const engine = await Engine.load();
const milanNeeds = milan.expect.needs;
const tdxNeeds = tdx.expect.needs;
const vcekNeed = (url) => [{ kind: "amd-kds-vcek", product: "Milan", url }];

test("only the three vendor hosts are ever contacted", () => {
  assert.deepEqual([...VENDOR_HOSTS].sort(), ["api.trustedservices.intel.com", "certificates.trustedservices.intel.com", "kdsintf.amd.com"]);
});

test("a need that names any other address is refused and nothing is fetched", async () => {
  const vendors = fakeVendors();
  const source = createCollateralSource({ fetch: vendors.fetch });
  const forged = [
    "https://evil.example/vcek/v1/Milan/00",
    "http://kdsintf.amd.com/vcek/v1/Milan/00",
    "https://kdsintf.amd.com.evil.example/vcek/v1/Milan/00",
    "https://kdsintf.amd.com@evil.example/vcek/v1/Milan/00",
    "https://user:secret@kdsintf.amd.com/vcek/v1/Milan/00",
    "https://kdsintf.amd.com:8443/vcek/v1/Milan/00",
    "https://kdsintf.amd.com./vcek/v1/Milan/00",
    "https://kdsintf.amd.com/vcek/v1/../../admin",
    "https://kdsintf.amd.com/elsewhere",
    "https://api.trustedservices.intel.com/elsewhere",
    "https://169.254.169.254/latest/meta-data/",
    "https://localhost/vcek/v1/Milan/00",
    "https://[::1]/vcek/v1/Milan/00",
    "file:///etc/passwd",
    "//kdsintf.amd.com/vcek/v1/Milan/00",
    "",
    42,
    null,
  ];
  for (const url of forged) {
    await assert.rejects(source.forNeeds(vcekNeed(url)), (error) => error instanceof CollateralError && error.code === "not_allowed", String(url));
    await assert.rejects(source.forNeeds([{ kind: "amd-kds-chain", product: "Milan", url }]), { code: "not_allowed" }, String(url));
    await assert.rejects(source.forNeeds([{ kind: "intel-pcs-tdx", urls: { ...urls.intel, tcb_info: url } }]), { code: "not_allowed" }, String(url));
  }
  // A good need before a forged one: every address is checked before the first request.
  await assert.rejects(source.forNeeds([...milanNeeds, ...vcekNeed("https://evil.example/")]), { code: "not_allowed" });
  await assert.rejects(source.forNeeds([{ kind: "fetch-this", url: urls.vcek.Milan }]), { code: "unfetchable" });
  await assert.rejects(source.forNeeds("https://evil.example/"), { code: "malformed" });
  assert.deepEqual(vendors.requests, []);
  assert.deepEqual(source.stats().upstream_requests, { "api.trustedservices.intel.com": 0, "certificates.trustedservices.intel.com": 0, "kdsintf.amd.com": 0 });
});

test("a redirect from a vendor is refused, not followed", async () => {
  const vendors = fakeVendors();
  vendors.answers.set(urls.vcek.Milan, () => new Response(null, { status: 302, headers: { location: "https://evil.example/vcek" } }));
  const source = createCollateralSource({ fetch: vendors.fetch });
  await assert.rejects(source.forNeeds(vcekNeed(urls.vcek.Milan)), { code: "upstream" });
  assert.deepEqual(vendors.requests, [urls.vcek.Milan]);
  assert.equal(vendors.inits[0].redirect, "manual");
  assert.equal(vendors.inits[0].method, "GET");
});

test("Intel's four answers become the collateral dcap-qvl reads, equal to the recorded one", async () => {
  const vendors = fakeVendors();
  const source = createCollateralSource({ fetch: vendors.fetch, now: clockAt(TDX_NOW) });
  const { collateral, sources, alternatives } = await source.forNeeds(tdxNeeds);
  const recorded = intel.collateral["near-gateway"];
  assert.deepEqual(collateral, {
    tdx: {
      pck_crl_issuer_chain: recorded.pck_crl_issuer_chain,
      root_ca_crl: hex(recorded.root_ca_crl),
      pck_crl: hex(recorded.pck_crl),
      tcb_info_issuer_chain: recorded.tcb_info_issuer_chain,
      tcb_info: recorded.tcb_info,
      tcb_info_signature: hex(recorded.tcb_info_signature),
      qe_identity_issuer_chain: recorded.qe_identity_issuer_chain,
      qe_identity: recorded.qe_identity,
      qe_identity_signature: hex(recorded.qe_identity_signature),
    },
  });
  assert.deepEqual(alternatives, []);
  assert.deepEqual(sources.map((s) => s.url).sort(), Object.values(urls.intel).sort());
  assert.ok(sources.every((s) => s.from === "upstream"));
  // Intel's signatures hold over the texts as assembled: the engine accepts the quote with them.
  const verdict = engine.verify({ ...tdx.request, collateral }, { now: TDX_NOW });
  assert.equal(verdict.result, "ok");
  assert.equal(verdict.trust_anchors, "production");
});

test("the signed part of an Intel answer is passed on byte for byte, not parsed and written again", async () => {
  const vendors = fakeVendors();
  // Valid JSON that no JSON writer would produce: any rewrite changes the bytes Intel signed.
  const inner = '{ "nextUpdate":"2099-01-01T00:00:00Z" ,"b":1.50,"text":"a \\"}\\u0041 ]","a":[ {"x":[1,2 ]} ] }';
  vendors.answers.set(urls.intel.tcb_info, () => new Response(` {"signature" : "AB01","tcbInfo" :${inner} } `, { headers: { "tcb-info-issuer-chain": "chain%20text" } }));
  const source = createCollateralSource({ fetch: vendors.fetch, now: clockAt(TDX_NOW) });
  const { collateral } = await source.forNeeds(tdxNeeds);
  assert.equal(collateral.tdx.tcb_info, inner);
  assert.equal(collateral.tdx.tcb_info_signature, "ab01");
  assert.equal(collateral.tdx.tcb_info_issuer_chain, "chain text");
});

test("an Intel answer in another shape is an error, never a guess", async () => {
  const bad = [
    ["not JSON", () => new Response("<html>", { headers: { "tcb-info-issuer-chain": "x" } })],
    ["no signature", () => new Response('{"tcbInfo":{}}', { headers: { "tcb-info-issuer-chain": "x" } })],
    ["signature not hex", () => new Response('{"tcbInfo":{},"signature":"zz"}', { headers: { "tcb-info-issuer-chain": "x" } })],
    ["the member twice", () => new Response('{"tcbInfo":{"a":1},"tcbInfo":{"a":2},"signature":"00"}', { headers: { "tcb-info-issuer-chain": "x" } })],
    ["no issuer chain", () => new Response('{"tcbInfo":{},"signature":"00"}')],
    ["a chain that is not URL-encoded", () => new Response('{"tcbInfo":{},"signature":"00"}', { headers: { "tcb-info-issuer-chain": "%E0%A4%A" } })],
  ];
  for (const [what, answer] of bad) {
    const vendors = fakeVendors();
    vendors.answers.set(urls.intel.tcb_info, answer);
    const source = createCollateralSource({ fetch: vendors.fetch, now: clockAt(TDX_NOW) });
    await assert.rejects(source.forNeeds(tdxNeeds), { code: "malformed" }, what);
  }
});

test("AMD: the VCEK and its chain, reused for 30 days", async () => {
  const vendors = fakeVendors();
  const clock = clockAt(MILAN_NOW);
  const source = createCollateralSource({ fetch: vendors.fetch, now: clock });
  const first = await source.forNeeds(milanNeeds);
  assert.deepEqual(first.collateral.snp_certs, [`base64:${Buffer.from(pemToDer(fixture("amd-milan-vcek.pem"))).toString("base64")}`, fixture("amd-milan-cert-chain.pem")]);
  assert.deepEqual(first.sources, [
    { url: urls.vcek.Milan, from: "upstream" },
    { url: urls.chain.Milan, from: "upstream" },
  ]);
  // Milan answered, so Genoa and Turin were never asked.
  assert.deepEqual(vendors.requests, [urls.vcek.Milan, urls.chain.Milan]);

  clock.now += 29 * 24 * 3600;
  const later = await source.forNeeds(milanNeeds);
  assert.deepEqual(later.collateral, first.collateral);
  assert.ok(later.sources.every((s) => s.from === "cache"));
  assert.equal(vendors.requests.length, 2);

  clock.now += 2 * 24 * 3600;
  await source.forNeeds(milanNeeds);
  assert.equal(vendors.requests.length, 4);
});

test("AMD: the candidates are asked in order until one has the certificate; a 404 is remembered for a minute", async () => {
  const vendors = fakeVendors();
  vendors.answers.delete(urls.vcek.Milan);
  vendors.answers.set(urls.vcek.Turin, () => new Response(pemToDer(fixture("amd-turin-vcek.pem"))));
  const clock = clockAt(MILAN_NOW);
  const source = createCollateralSource({ fetch: vendors.fetch, now: clock });
  const { collateral } = await source.forNeeds(milanNeeds);
  assert.deepEqual(vendors.requests, [urls.vcek.Milan, urls.vcek.Genoa, urls.vcek.Turin, urls.chain.Turin]);
  assert.equal(collateral.snp_certs[1], fixture("amd-turin-cert-chain.pem"));

  // No product has it: an answer, not a retry storm.
  const none = fakeVendors();
  none.answers.delete(urls.vcek.Milan);
  const empty = createCollateralSource({ fetch: none.fetch, now: clock });
  await assert.rejects(empty.forNeeds(milanNeeds), { code: "not_found", retryable: false });
  await assert.rejects(empty.forNeeds(milanNeeds), { code: "not_found" });
  assert.equal(none.requests.length, 3);
  clock.now += 61;
  await assert.rejects(empty.forNeeds(milanNeeds), { code: "not_found" });
  assert.equal(none.requests.length, 6);
});

test("AMD: a Milan 500 still allows a cached Genoa VCEK and chain", async () => {
  const vendors = fakeVendors();
  vendors.answers.set(urls.vcek.Genoa, () => new Response("Genoa VCEK"));
  vendors.answers.set(urls.vcek.Milan, () => new Response(null, { status: 500 }));
  const source = createCollateralSource({ fetch: vendors.fetch, now: clockAt(MILAN_NOW) });
  const genoa = await source.forNeeds(milanNeeds.filter((need) => need.product === "Genoa"));
  vendors.requests.length = 0;

  const result = await source.forNeeds(milanNeeds);
  assert.deepEqual(result.collateral, genoa.collateral);
  assert.deepEqual(result.sources, [
    { url: urls.vcek.Genoa, from: "cache" },
    { url: urls.chain.Genoa, from: "cache" },
  ]);
  assert.deepEqual(vendors.requests, [urls.vcek.Milan]);
});

test("AMD: a Milan 500 keeps its cooldown error when no cached candidate is usable", async () => {
  const vendors = fakeVendors();
  vendors.answers.set(urls.vcek.Milan, () => new Response(null, { status: 500, headers: { "retry-after": "42" } }));
  const source = createCollateralSource({ fetch: vendors.fetch, now: clockAt(MILAN_NOW) });
  await assert.rejects(source.forNeeds(milanNeeds), { code: "rate_limited", status: 500, retryAfterSeconds: 42 });
  assert.deepEqual(vendors.requests, [urls.vcek.Milan]);
});

test("AMD: ten callers during cooldown share one cache read per candidate chain", async () => {
  const vendors = fakeVendors();
  const needs = vector("snp.json", "real-milan-chain-missing").expect.needs;
  const store = mapStore();
  const reads = [];
  store.get = (key) => {
    reads.push(key);
    return store.entries.get(key);
  };
  const source = createCollateralSource({ fetch: vendors.fetch, now: clockAt(MILAN_NOW), store });
  await source.forNeeds(needs.filter((need) => need.product === "Genoa"));
  vendors.answers.set(urls.chain.Milan, () => new Response(null, { status: 500 }));
  await assert.rejects(source.forNeeds(needs.filter((need) => need.product === "Milan")), { code: "rate_limited" });
  reads.length = 0;

  const results = await Promise.all(Array.from({ length: 10 }, () => source.forNeeds(needs)));
  assert.deepEqual(reads, [urls.chain.Milan, urls.chain.Genoa, urls.chain.Turin]);
  for (const result of results) assert.deepEqual(result.sources, [{ url: urls.chain.Genoa, from: "cache" }]);
  assert.deepEqual(vendors.requests, [urls.chain.Genoa, urls.chain.Milan]);
});

test("AMD: when only the chain is missing and the report names no product, every chain is a candidate", async () => {
  const vendors = fakeVendors();
  const source = createCollateralSource({ fetch: vendors.fetch, now: clockAt(MILAN_NOW) });
  const needs = vector("snp.json", "real-milan-chain-missing").expect.needs;
  const { collateral, alternatives } = await source.forNeeds(needs);
  assert.deepEqual(collateral, { snp_certs: [fixture("amd-milan-cert-chain.pem")] });
  assert.deepEqual(alternatives, [{ snp_certs: [fixture("amd-genoa-cert-chain.pem")] }, { snp_certs: [fixture("amd-turin-cert-chain.pem")] }]);
});

test("a VLEK certificate cannot be fetched and is reported so", async () => {
  const vendors = fakeVendors();
  const source = createCollateralSource({ fetch: vendors.fetch });
  const needs = vector("snp.json", "synthetic-vlek-certificate-missing").expect.needs;
  await assert.rejects(source.forNeeds(needs), { code: "unfetchable", retryable: false });
  assert.deepEqual(vendors.requests, []);
});

test("Intel's documents are reused for an hour, and never past their own nextUpdate", async () => {
  const vendors = fakeVendors();
  const clock = clockAt(TDX_NOW);
  const source = createCollateralSource({ fetch: vendors.fetch, now: clock });
  await source.forNeeds(tdxNeeds);
  clock.now += 3599;
  const reused = await source.forNeeds(tdxNeeds);
  assert.ok(reused.sources.every((s) => s.from === "cache"));
  assert.equal(vendors.requests.length, 4);
  clock.now += 2;
  await source.forNeeds(tdxNeeds);
  assert.equal(vendors.requests.length, 8);

  // A TCB info that Intel replaces in ten minutes is asked for again after ten minutes.
  const soon = fakeVendors();
  const platform = structuredClone(intel.collateral["near-gateway"]);
  platform.tcb_info = JSON.stringify({ ...JSON.parse(platform.tcb_info), nextUpdate: new Date((TDX_NOW + 600) * 1000).toISOString() });
  for (const [url, answer] of Object.entries(intelAnswers(platform))) soon.answers.set(url, answer);
  const soonClock = clockAt(TDX_NOW);
  const soonSource = createCollateralSource({ fetch: soon.fetch, now: soonClock });
  await soonSource.forNeeds(tdxNeeds);
  soonClock.now += 601;
  await soonSource.forNeeds(tdxNeeds);
  assert.equal(soon.count(urls.intel.tcb_info), 2);
  assert.equal(soon.count(urls.intel.qe_identity), 1);
});

test("callers that need the same address at the same time share one request", async () => {
  const vendors = fakeVendors();
  const source = createCollateralSource({ fetch: vendors.fetch, now: clockAt(TDX_NOW) });
  const all = await Promise.all([...Array.from({ length: 40 }, () => source.forNeeds(tdxNeeds)), ...Array.from({ length: 40 }, () => source.forNeeds(milanNeeds))]);
  assert.equal(all.length, 80);
  for (const url of [...Object.values(urls.intel), urls.vcek.Milan, urls.chain.Milan]) assert.equal(vendors.count(url), 1, url);
  const stats = source.stats();
  assert.equal(stats.upstream_requests["kdsintf.amd.com"], 2);
  assert.equal(stats.upstream_requests["api.trustedservices.intel.com"], 3);
  assert.equal(stats.upstream_requests["certificates.trustedservices.intel.com"], 1);
  assert.ok(stats.coalesced >= 39 * 4, `coalesced ${stats.coalesced}`);
  assert.equal(stats.rate_limited, 0);
});

test("at most two requests are open to one host at a time", async () => {
  let open = 0;
  let most = 0;
  const asked = [];
  const fetch = async (url) => {
    asked.push(url);
    open++;
    most = Math.max(most, open);
    await new Promise((resolve) => setTimeout(resolve, 5));
    open--;
    return new Response("none", { status: 404 });
  };
  const source = createCollateralSource({ fetch });
  const chips = Array.from({ length: 9 }, (_, i) => `https://kdsintf.amd.com/vcek/v1/Milan/${String(i).padStart(128, "0")}?blSPL=1&teeSPL=0&snpSPL=1&ucodeSPL=1`);
  const results = await Promise.allSettled(chips.map((url) => source.forNeeds(vcekNeed(url))));
  assert.ok(results.every((r) => r.status === "rejected" && r.reason.code === "not_found"));
  assert.equal(asked.length, 9);
  assert.equal(most, 2);

  open = 0;
  most = 0;
  const wide = createCollateralSource({ fetch, limits: { perHost: 5 } });
  await Promise.allSettled(chips.map((url) => wide.forNeeds(vcekNeed(url))));
  assert.equal(most, 5);
});

test("a full queue is refused at once instead of growing", async () => {
  const waiting = [];
  const fetch = () => new Promise((resolve) => waiting.push(() => resolve(new Response("none", { status: 404 }))));
  const source = createCollateralSource({ fetch, limits: { perHost: 1, maxQueue: 2 } });
  const chips = Array.from({ length: 5 }, (_, i) => `https://kdsintf.amd.com/vcek/v1/Milan/${i}`);
  const results = chips.map((url) => source.forNeeds(vcekNeed(url)).then(
    () => "ok",
    (error) => error.code,
  ));
  await new Promise((resolve) => setImmediate(resolve));
  // One is asking, two wait, the other two were turned away.
  assert.equal(waiting.length, 1);
  while (waiting.length > 0) {
    waiting.shift()();
    await new Promise((resolve) => setImmediate(resolve));
  }
  assert.deepEqual((await Promise.all(results)).sort(), ["busy", "busy", "not_found", "not_found", "not_found"]);
});

test("after a 429 or 5xx the host is left alone until Retry-After has passed", async () => {
  for (const status of [429, 500, 503, 599]) {
    const vendors = fakeVendors();
    const good = vendors.answers.get(urls.vcek.Milan);
    vendors.answers.set(urls.vcek.Milan, () => new Response("slow down", { status, headers: { "retry-after": "30" } }));
    const clock = clockAt(MILAN_NOW);
    const source = createCollateralSource({ fetch: vendors.fetch, now: clock });
    await assert.rejects(source.forNeeds(milanNeeds), (error) => error.code === "rate_limited" && error.retryAfterSeconds === 30 && error.retryable === true);
    assert.deepEqual(vendors.requests, [urls.vcek.Milan]);

    // During the pause: no request at all, to any address of that host.
    vendors.answers.set(urls.vcek.Milan, good);
    clock.now += 10;
    await assert.rejects(source.forNeeds(milanNeeds), (error) => error.code === "rate_limited" && error.retryAfterSeconds === 20);
    await assert.rejects(source.forNeeds([{ kind: "amd-kds-chain", product: "Genoa", url: urls.chain.Genoa }]), { code: "rate_limited" });
    assert.equal(vendors.requests.length, 1);
    // Another vendor is not affected.
    await source.forNeeds(tdxNeeds);
    assert.equal(vendors.requests.length, 5);

    clock.now += 20;
    const { collateral } = await source.forNeeds(milanNeeds);
    assert.equal(collateral.snp_certs.length, 2);
    const stats = source.stats();
    assert.equal(stats.rate_limited, 1);
    assert.equal(stats.cooldown_fast_fails, 2);
    assert.equal(stats.upstream_requests["kdsintf.amd.com"], 3);
  }
});

test("Retry-After as a date, missing, and far too long", async () => {
  const pauseAfter = async (headers) => {
    const vendors = fakeVendors();
    vendors.answers.set(urls.vcek.Milan, () => new Response("slow down", { status: 429, headers }));
    const source = createCollateralSource({ fetch: vendors.fetch, now: clockAt(MILAN_NOW) });
    return source.forNeeds(milanNeeds).then(
      () => assert.fail("not limited"),
      (error) => error.retryAfterSeconds,
    );
  };
  assert.equal(await pauseAfter({ "retry-after": new Date((MILAN_NOW + 90) * 1000).toUTCString() }), 90);
  assert.equal(await pauseAfter({}), 30);
  assert.equal(await pauseAfter({ "retry-after": "soon" }), 30);
  assert.equal(await pauseAfter({ "retry-after": "86400" }), 600);
  assert.equal(await pauseAfter({ "retry-after": "0" }), 1);
  assert.equal(await pauseAfter({ "retry-after": new Date((MILAN_NOW - 5) * 1000).toUTCString() }), 1);
});

test("a vendor that cannot be reached or answers with an error is an error that can be retried", async () => {
  const down = createCollateralSource({
    fetch: async () => {
      throw new TypeError("fetch failed");
    },
  });
  await assert.rejects(down.forNeeds(tdxNeeds), { code: "upstream", retryable: true });
  const vendors = fakeVendors();
  vendors.answers.set(urls.intel.qe_identity, () => new Response("oops", { status: 400 }));
  const source = createCollateralSource({ fetch: vendors.fetch, now: clockAt(TDX_NOW) });
  await assert.rejects(source.forNeeds(tdxNeeds), { code: "upstream" });
  // The error was not cached: the next call asks again.
  await assert.rejects(source.forNeeds(tdxNeeds), { code: "upstream" });
  assert.equal(vendors.count(urls.intel.qe_identity), 2);
  assert.equal(vendors.count(urls.intel.tcb_info), 1);
  assert.equal(source.stats().upstream_errors, 2);
});

test("an answer larger than a vendor's can be is not read to the end", async () => {
  const vendors = fakeVendors();
  vendors.answers.set(urls.vcek.Milan, () => new Response(new Uint8Array(4096)));
  const source = createCollateralSource({ fetch: vendors.fetch, limits: { maxResponseBytes: 1024 } });
  await assert.rejects(source.forNeeds(milanNeeds), { code: "malformed" });
});

test("a store that fails costs a fetch, not the answer", async () => {
  const vendors = fakeVendors();
  const broken = {
    get() {
      throw new Error("store down");
    },
    set() {
      return Promise.reject(new Error("store down"));
    },
  };
  const source = createCollateralSource({ fetch: vendors.fetch, store: broken, now: clockAt(MILAN_NOW) });
  assert.equal((await source.forNeeds(milanNeeds)).collateral.snp_certs.length, 2);
  assert.equal((await source.forNeeds(milanNeeds)).collateral.snp_certs.length, 2);
  assert.equal(vendors.requests.length, 4);
  assert.equal(source.stats().store_errors, 8);
});

test("a cache entry that is not one of ours, or is past its time, counts as no entry", async () => {
  const vendors = fakeVendors();
  const store = mapStore();
  const clock = clockAt(MILAN_NOW);
  const source = createCollateralSource({ fetch: vendors.fetch, store, now: clock });
  await source.forNeeds(milanNeeds);
  const good = JSON.parse(store.entries.get(urls.vcek.Milan));
  assert.deepEqual(Object.keys(good).sort(), ["body", "expires", "headers", "status", "v"]);
  for (const entry of ["not json", "{}", JSON.stringify({ ...good, v: 2 }), JSON.stringify({ ...good, status: 302 }), JSON.stringify({ ...good, expires: MILAN_NOW - 1 }), JSON.stringify({ ...good, expires: "never" }), JSON.stringify({ ...good, body: "***" }), 7]) {
    store.entries.set(urls.vcek.Milan, entry);
    const before = vendors.count(urls.vcek.Milan);
    const { sources } = await source.forNeeds(milanNeeds);
    assert.equal(vendors.count(urls.vcek.Milan), before + 1, String(entry).slice(0, 40));
    assert.equal(sources[0].from, "upstream");
  }
});

test("an async store works the same", async () => {
  const vendors = fakeVendors();
  const inner = mapStore();
  const store = { get: async (key) => inner.get(key), set: async (key, value, ttl) => inner.set(key, value, ttl) };
  const source = createCollateralSource({ fetch: vendors.fetch, store, now: clockAt(MILAN_NOW) });
  await Promise.all(Array.from({ length: 20 }, () => source.forNeeds(milanNeeds)));
  assert.equal(vendors.requests.length, 2);
  assert.ok((await source.forNeeds(milanNeeds)).sources.every((s) => s.from === "cache"));
});

test("the default store drops the least recently used entry at its bounds", () => {
  const store = createMemoryStore({ maxEntries: 3 });
  for (const key of ["a", "b", "c"]) store.set(key, key.toUpperCase(), 60);
  assert.equal(store.get("a"), "A");
  store.set("d", "D", 60);
  assert.equal(store.get("b"), undefined);
  assert.deepEqual([store.get("a"), store.get("c"), store.get("d")], ["A", "C", "D"]);
  assert.equal(store.size, 3);

  const small = createMemoryStore({ maxBytes: 100 });
  small.set("k1", "x".repeat(30), 60);
  small.set("k2", "y".repeat(30), 60);
  assert.equal(small.get("k1"), undefined);
  assert.equal(small.get("k2"), "y".repeat(30));
  small.set("huge", "z".repeat(1000), 60);
  assert.equal(small.get("huge"), undefined);
});

test("a collateral source cannot be made without a fetch", () => {
  assert.throws(() => createCollateralSource({}), TypeError);
  assert.throws(() => createCollateralSource(), TypeError);
});

test("a cache write that never settles cannot strand this URL or its waiters", { timeout: 2000 }, async () => {
  const vendors = fakeVendors();
  const store = { get: () => undefined, set: () => new Promise(() => {}) };
  const source = createCollateralSource({ fetch: vendors.fetch, store, limits: { timeoutMs: 30 } });
  const load = () => source.forNeeds(vcekNeed(urls.vcek.Milan));
  const [first, joined] = await Promise.all([load(), load()]);
  assert.deepEqual(joined, first);
  assert.equal(vendors.requests.length, 1);
  assert.deepEqual(await load(), first);
  assert.equal(vendors.requests.length, 2);
  assert.equal(source.stats().store_errors, 2);
});

test("a stalled cache read times out as a miss", { timeout: 2000 }, async () => {
  const vendors = fakeVendors();
  const store = { get: () => new Promise(() => {}), set() {} };
  const source = createCollateralSource({ fetch: vendors.fetch, store, limits: { timeoutMs: 30 } });
  await source.forNeeds(vcekNeed(urls.vcek.Milan));
  assert.equal(vendors.requests.length, 1);
  assert.equal(source.stats().store_errors, 1);
});

test("an expired flight cannot delete its replacement when it finishes", async (t) => {
  const clock = t.mock.method(Date, "now", () => 1000);
  const first = Promise.withResolvers();
  const second = Promise.withResolvers();
  let count = 0;
  const source = createCollateralSource({ fetch: () => (++count === 1 ? first : second).promise, ttl: { amd: 0 } });
  const load = () => source.forNeeds(vcekNeed(urls.vcek.Milan));
  const old = load();
  await new Promise(setImmediate);
  clock.mock.mockImplementation(() => 31000);
  const current = load();
  await new Promise(setImmediate);
  assert.equal(count, 2);
  first.resolve(new Response("old"));
  await old;
  const joined = load();
  second.resolve(new Response("new"));
  assert.deepEqual(await joined, await current);
  assert.equal(count, 2);
});

test("a concurrent one-second 503 cannot shorten a 120-second 429 cooldown", async () => {
  const vendors = fakeVendors();
  const clock = clockAt(MILAN_NOW);
  const short = Promise.withResolvers();
  vendors.answers.set(urls.vcek.Milan, () => new Response(null, { status: 429, headers: { "retry-after": "120" } }));
  vendors.answers.set(urls.vcek.Genoa, () => short.promise);
  const source = createCollateralSource({ fetch: vendors.fetch, now: clock });
  const longCall = source.forNeeds(vcekNeed(urls.vcek.Milan));
  const shortCall = source.forNeeds(vcekNeed(urls.vcek.Genoa));
  await assert.rejects(longCall, { code: "rate_limited", retryAfterSeconds: 120 });
  clock.now++;
  short.resolve(new Response(null, { status: 503, headers: { "retry-after": "1" } }));
  await assert.rejects(shortCall, { code: "rate_limited", retryAfterSeconds: 119 });
  clock.now += 2;
  await assert.rejects(source.forNeeds(vcekNeed(urls.vcek.Turin)), { code: "rate_limited", retryAfterSeconds: 117 });
  assert.equal(vendors.requests.length, 2);
});
