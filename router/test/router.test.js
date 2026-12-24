// The router end to end with genuine evidence: POST /v1/verify fetches what the engine asks
// for from vendors that answer from the recorded fixtures.

import assert from "node:assert/strict";
import { after, test } from "node:test";
import { Engine, VerifierPool } from "@tzarebczan/tee-attest-wasm";
import { disagreements } from "../../wasm/test/vector-check.js";
import { createCollateralSource, createRouter, createVerifier } from "../src/index.js";
import { call, clockAt, fakeVendors, fixture, mapStore, milan, MILAN_NOW, pemToDer, tdx, TDX_NOW, urls, vector } from "./helpers.js";

const engine = await Engine.load();
const pool = await VerifierPool.create({ source: engine.module, size: 4 });
after(() => pool.close());

/** A router whose clock and vendors the test holds. */
function routerAt(start, options = {}) {
  const vendors = fakeVendors();
  const clock = clockAt(start);
  const store = mapStore();
  const collateral = createCollateralSource({ fetch: vendors.fetch, now: clock, store });
  return { router: createRouter({ engine, collateral, now: clock, ...options }), vendors, clock, store, collateral };
}

test("a genuine Milan report with no certificates: the VCEK and the chain are fetched, then cached", async () => {
  const { router, vendors } = routerAt(MILAN_NOW);
  const first = await call(router, "/v1/verify", { request: milan.request });
  assert.equal(first.status, 200);
  assert.equal(first.body.collateral, "fetched");
  assert.equal(first.body.verdict.ok, true);
  assert.equal(first.body.verdict.trust_anchors, "production");
  // The same verdict, check for check, as when the caller sends AMD's certificates itself.
  assert.deepEqual(disagreements(vector("snp.json", "real-milan-vcek"), first.body.verdict), []);
  assert.deepEqual(vendors.requests, [urls.vcek.Milan, urls.chain.Milan]);

  const second = await call(router, "/v1/verify", { request: milan.request });
  assert.equal(second.status, 200);
  assert.equal(second.body.collateral, "cache");
  assert.deepEqual(second.body.verdict, first.body.verdict);
  assert.equal(vendors.requests.length, 2);

  const stats = (await call(router, "/v1/stats")).body;
  assert.equal(stats.collateral.hits, 2);
  assert.deepEqual(stats.collateral.upstream_requests, { "api.trustedservices.intel.com": 0, "certificates.trustedservices.intel.com": 0, "kdsintf.amd.com": 2 });
  assert.equal(stats.verdicts.ok, 2);
});

test("a genuine TDX quote with no collateral: four fetches from Intel, then cached", async () => {
  const { router, vendors } = routerAt(TDX_NOW);
  const first = await call(router, "/v1/verify", { request: tdx.request });
  assert.equal(first.status, 200);
  assert.equal(first.body.collateral, "fetched");
  assert.deepEqual(disagreements(vector("tdx.json", "real-tdx-quote"), first.body.verdict), []);
  assert.deepEqual([...vendors.requests].sort(), Object.values(urls.intel).sort());

  const second = await call(router, "/v1/verify", { request: tdx.request });
  assert.equal(second.body.collateral, "cache");
  assert.equal(second.body.verdict.ok, true);
  assert.equal(vendors.requests.length, 4);
});

test("the verdict says where its collateral came from", async () => {
  const { router, vendors } = routerAt(MILAN_NOW);
  const own = await call(router, "/v1/verify", { request: vector("snp.json", "real-milan-certs-as-collateral").request });
  assert.equal(own.body.verdict.ok, true);
  assert.equal(own.body.collateral, "request");
  // Certificates inside the evidence are evidence: nothing was added.
  const inEvidence = await call(router, "/v1/verify", { request: vector("snp.json", "real-milan-vcek").request });
  assert.equal(inEvidence.body.verdict.ok, true);
  assert.equal(inEvidence.body.collateral, "none");
  assert.deepEqual(vendors.requests, []);

  const nitro = vector("nitro.json", "real-nitro-nonce");
  const forNitro = routerAt(nitro.host.now);
  const answer = await call(forNitro.router, "/v1/verify", { request: nitro.request });
  assert.equal(answer.body.verdict.ok, true);
  assert.equal(answer.body.collateral, "none");
  assert.deepEqual(forNitro.vendors.requests, []);
});

test("a caller's own collateral is judged as it is: the router does not replace or complete it", async () => {
  const { router, vendors } = routerAt(MILAN_NOW);
  const request = { ...milan.request, collateral: { snp_certs: [fixture("amd-milan-vcek.pem")] } };
  const answer = await call(router, "/v1/verify", { request });
  assert.equal(answer.status, 503);
  assert.equal(answer.body.verdict.result, "verifier_unavailable");
  assert.equal(answer.body.collateral, "none");
  assert.deepEqual(vendors.requests, []);
});

test("a partial Milan chain is completed and verified without refetching the VCEK", async () => {
  const { request } = vector("snp.json", "real-milan-vcek-partial-chain");
  const { router, vendors } = routerAt(MILAN_NOW);
  const answer = await call(router, "/v1/verify", { request });
  assert.equal(answer.body.verdict.ok, true);
  assert.equal(answer.body.collateral, "fetched");
  assert.deepEqual(vendors.requests, [urls.chain.Milan, urls.chain.Genoa, urls.chain.Turin]);
});

test("a VCEK that came with the evidence: only the chain is fetched, and the right one is found", async () => {
  const chainMissing = vector("snp.json", "real-milan-chain-missing");
  const { router, vendors } = routerAt(MILAN_NOW);
  const answer = await call(router, "/v1/verify", { request: chainMissing.request });
  assert.equal(answer.body.verdict.ok, true);
  assert.equal(answer.body.collateral, "fetched");
  assert.deepEqual(vendors.requests, [urls.chain.Milan, urls.chain.Genoa, urls.chain.Turin]);

  // The report names no product. Here the chain that fits is the last candidate.
  const swapped = routerAt(MILAN_NOW);
  swapped.vendors.answers.set(urls.chain.Milan, () => new Response(fixture("amd-turin-cert-chain.pem")));
  swapped.vendors.answers.set(urls.chain.Turin, () => new Response(fixture("amd-milan-cert-chain.pem")));
  const found = await call(swapped.router, "/v1/verify", { request: chainMissing.request });
  assert.equal(found.body.verdict.ok, true);
  assert.equal(found.body.verdict.facts.product, "Milan");

  // No candidate fits: the answer is a rejection of the quote, not an error.
  const none = routerAt(MILAN_NOW);
  none.vendors.answers.set(urls.chain.Milan, () => new Response(fixture("amd-turin-cert-chain.pem")));
  const rejected = await call(none.router, "/v1/verify", { request: chainMissing.request });
  assert.equal(rejected.status, 200);
  assert.equal(rejected.body.verdict.result, "attestation_rejected");
  assert.deepEqual(rejected.body.verdict.checks.map((c) => [c.name, c.ok]), [["quote", false]]);
});

for (const cached of ["Milan", "Genoa", "none"]) {
  test(`AMD cooldown with a supplied Milan VCEK and cached chain: ${cached}`, async () => {
    const { request, expect } = vector("snp.json", "real-milan-chain-missing");
    const { router, vendors, collateral } = routerAt(MILAN_NOW);
    if (cached !== "none") await collateral.forNeeds(expect.needs.filter((need) => need.product === cached));
    vendors.requests.length = 0;
    const unavailable = () => new Response(null, { status: 500, headers: { "retry-after": "42" } });
    vendors.answers.set(urls.chain.Milan, unavailable);
    if (cached === "Milan") {
      // A fresh Milan chain skips its upstream, so start the host cooldown on the VCEK.
      vendors.answers.set(urls.vcek.Milan, unavailable);
      await assert.rejects(collateral.forNeeds(milan.expect.needs), { code: "rate_limited" });
    }

    const answer = await call(router, "/v1/verify", { request });
    if (cached === "Milan") {
      assert.equal(answer.status, 200);
      assert.equal(answer.body.verdict.ok, true);
      assert.equal(answer.body.collateral, "cache");
      assert.deepEqual(vendors.requests, [urls.vcek.Milan]);
    } else {
      assert.equal(answer.status, 503);
      assert.equal(answer.headers.get("retry-after"), "42");
      assert.equal(answer.body.verdict.result, "verifier_unavailable");
      assert.equal(answer.body.verdict.error.collateral_error.code, "rate_limited");
      assert.deepEqual(answer.body.verdict.error.needs, expect.needs);
      assert.deepEqual(vendors.requests, [urls.chain.Milan]);
    }
  });
}

test("100 verifications of one report at once: one VCEK request and one chain request", async () => {
  const vendors = fakeVendors();
  const clock = clockAt(MILAN_NOW);
  const router = createRouter({ pool, collateral: createCollateralSource({ fetch: vendors.fetch, now: clock }), now: clock });
  const answers = await Promise.all(Array.from({ length: 100 }, () => call(router, "/v1/verify", { request: milan.request })));
  assert.equal(answers.length, 100);
  for (const answer of answers) {
    assert.equal(answer.status, 200);
    assert.equal(answer.body.verdict.ok, true);
  }
  assert.equal(vendors.count(urls.vcek.Milan), 1);
  assert.equal(vendors.count(urls.chain.Milan), 1);
  assert.equal(vendors.requests.length, 2);
  const stats = router.stats();
  assert.equal(stats.collateral.upstream_requests["kdsintf.amd.com"], 2);
  assert.equal(stats.verdicts.ok, 100);
  assert.ok(stats.collateral.coalesced > 0);
});

test("AMD answers 429: 503 with Retry-After, no request during the pause, success after it", async () => {
  const { router, vendors, clock } = routerAt(MILAN_NOW);
  const good = vendors.answers.get(urls.vcek.Milan);
  vendors.answers.set(urls.vcek.Milan, () => new Response("slow down", { status: 429, headers: { "retry-after": "30" } }));

  const limited = await call(router, "/v1/verify", { request: milan.request });
  assert.equal(limited.status, 503);
  assert.equal(limited.headers.get("retry-after"), "30");
  assert.equal(limited.body.verdict.ok, false);
  assert.equal(limited.body.verdict.result, "verifier_unavailable");
  assert.equal(limited.body.verdict.error.retry_after_seconds, 30);
  assert.equal(limited.body.verdict.error.collateral_error.code, "rate_limited");
  // The engine's list of what is missing is still there for a caller that can fetch it itself.
  assert.deepEqual(limited.body.verdict.error.needs, milan.expect.needs);
  assert.equal(limited.body.collateral, "none");
  assert.equal(vendors.requests.length, 1);

  vendors.answers.set(urls.vcek.Milan, good);
  clock.now += 12;
  for (let i = 0; i < 5; i++) {
    const waiting = await call(router, "/v1/verify", { request: milan.request });
    assert.equal(waiting.status, 503);
    assert.equal(waiting.headers.get("retry-after"), "18");
    assert.equal(waiting.body.verdict.error.retry_after_seconds, 18);
  }
  const forOthers = await call(router, "/v1/collateral", { request: { provider: milan.request.provider, evidence: milan.request.evidence } });
  assert.equal(forOthers.status, 503);
  assert.equal(forOthers.headers.get("retry-after"), "18");
  assert.equal(vendors.requests.length, 1);

  clock.now += 18;
  const after = await call(router, "/v1/verify", { request: milan.request });
  assert.equal(after.status, 200);
  assert.equal(after.body.verdict.ok, true);
  assert.deepEqual(vendors.requests, [urls.vcek.Milan, urls.vcek.Milan, urls.chain.Milan]);
  const stats = router.stats().collateral;
  assert.equal(stats.rate_limited, 1);
  assert.equal(stats.cooldown_fast_fails, 6);
});

test("vendors that cannot be reached: 503 with the default Retry-After, and the verdict is not ok", async () => {
  const collateral = createCollateralSource({
    fetch: async () => {
      throw new TypeError("fetch failed");
    },
  });
  const router = createRouter({ engine, collateral, now: clockAt(TDX_NOW), retryAfterSeconds: 7 });
  const answer = await call(router, "/v1/verify", { request: tdx.request });
  assert.equal(answer.status, 503);
  assert.equal(answer.headers.get("retry-after"), "7");
  assert.equal(answer.body.verdict.ok, false);
  assert.equal(answer.body.verdict.error.collateral_error.code, "upstream");
  assert.equal(answer.body.verdict.error.retry_after_seconds, undefined);

  // With no collateral source at all the router never fetches.
  const offline = createRouter({ engine, now: clockAt(TDX_NOW) });
  const plain = await call(offline, "/v1/verify", { request: tdx.request });
  assert.equal(plain.status, 503);
  assert.equal(plain.headers.get("retry-after"), "30");
  assert.deepEqual(disagreements(tdx, plain.body.verdict), []);
});

test("a collateral source that throws anything at all leaves the verdict unavailable and tells nothing", async () => {
  const collateral = {
    async forNeeds() {
      throw new Error("ECONNREFUSED 10.0.0.7:8443 with token hunter2");
    },
  };
  const router = createRouter({ engine, collateral, now: clockAt(MILAN_NOW) });
  const answer = await call(router, "/v1/verify", { request: milan.request });
  assert.equal(answer.status, 503);
  assert.equal(answer.body.verdict.ok, false);
  assert.deepEqual(answer.body.verdict.error.collateral_error, { code: "failed", message: "the collateral source failed", retryable: true });
  assert.ok(!answer.raw.includes("hunter2"));
});

// The cache is not trusted. Whatever sits in it, the engine checks the vendor's signatures
// again on every call: a poisoned entry can cost a verification, it cannot grant one.
test("a poisoned cache: a VCEK for another chip is rejected", async () => {
  const { router, store, vendors } = routerAt(MILAN_NOW);
  assert.equal((await call(router, "/v1/verify", { request: milan.request })).body.verdict.ok, true);
  const entry = JSON.parse(store.entries.get(urls.vcek.Milan));
  entry.body = Buffer.from(pemToDer(fixture("amd-turin-vcek.pem"))).toString("base64");
  store.entries.set(urls.vcek.Milan, JSON.stringify(entry));

  const answer = await call(router, "/v1/verify", { request: milan.request });
  assert.equal(answer.body.collateral, "cache");
  assert.equal(answer.body.verdict.ok, false);
  assert.equal(answer.body.verdict.result, "attestation_rejected");
  assert.deepEqual(answer.body.verdict.checks.map((c) => [c.name, c.ok]), [["quote", false]]);
  assert.equal(vendors.requests.length, 2);
});

test("a poisoned cache: a chain that ends in someone else's root is rejected", async () => {
  const { router, store } = routerAt(MILAN_NOW);
  await call(router, "/v1/verify", { request: milan.request });
  // A complete, well-formed chain of a private PKI, with a leaf made for this very report's chip.
  const synthetic = vector("snp.json", "synthetic-milan-vcek").request.evidence.snp.certs;
  const entry = JSON.parse(store.entries.get(urls.chain.Milan));
  entry.body = Buffer.from(synthetic.slice(1).join("\n")).toString("base64");
  store.entries.set(urls.chain.Milan, JSON.stringify(entry));
  const answer = await call(router, "/v1/verify", { request: milan.request });
  assert.equal(answer.body.verdict.ok, false);
  assert.equal(answer.body.verdict.result, "attestation_rejected");
});

test("a poisoned cache: bytes that are no certificate are never ok", async () => {
  const { router, store } = routerAt(MILAN_NOW);
  await call(router, "/v1/verify", { request: milan.request });
  const entry = JSON.parse(store.entries.get(urls.vcek.Milan));
  entry.body = Buffer.from("not a certificate at all").toString("base64");
  store.entries.set(urls.vcek.Milan, JSON.stringify(entry));
  const answer = await call(router, "/v1/verify", { request: milan.request });
  assert.equal(answer.body.verdict.ok, false);
  assert.notEqual(answer.body.verdict.result, "ok");
});

test("a poisoned cache: a TCB info edited after Intel signed it is rejected", async () => {
  const { router, store, vendors } = routerAt(TDX_NOW);
  assert.equal((await call(router, "/v1/verify", { request: tdx.request })).body.verdict.ok, true);
  const entry = JSON.parse(store.entries.get(urls.intel.tcb_info));
  const document = Buffer.from(entry.body, "base64").toString();
  // The edit a cache poisoner wants: every platform level reads as patched.
  const edited = document.replaceAll('"tcbStatus":"OutOfDate"', '"tcbStatus":"UpToDate"').replaceAll('"tcbStatus":"OutOfDateConfigurationNeeded"', '"tcbStatus":"UpToDate"');
  assert.notEqual(edited, document);
  entry.body = Buffer.from(edited).toString("base64");
  store.entries.set(urls.intel.tcb_info, JSON.stringify(entry));

  const answer = await call(router, "/v1/verify", { request: tdx.request });
  assert.equal(answer.status, 200);
  assert.equal(answer.body.collateral, "cache");
  assert.equal(answer.body.verdict.ok, false);
  assert.equal(answer.body.verdict.result, "attestation_rejected");
  assert.deepEqual(answer.body.verdict.checks.map((c) => [c.name, c.ok]), [["quote", false]]);
  assert.equal(vendors.requests.length, 4);
});

test("a poisoned cache: a revocation list or signature swapped for another's is rejected", async () => {
  for (const [url, change] of [
    [urls.intel.pck_crl, (entry) => ({ ...entry, body: Buffer.from(Uint8Array.from(JSON.parse(fixture("intel-collateral.json")).collateral["near-gateway"].root_ca_crl)).toString("base64") })],
    [urls.intel.qe_identity, (entry) => ({ ...entry, body: Buffer.from(Buffer.from(entry.body, "base64").toString().replace(/"signature":"../, '"signature":"00')).toString("base64") })],
    [urls.intel.tcb_info, (entry) => ({ ...entry, headers: {} })],
  ]) {
    const { router, store } = routerAt(TDX_NOW);
    await call(router, "/v1/verify", { request: tdx.request });
    store.entries.set(url, JSON.stringify(change(JSON.parse(store.entries.get(url)))));
    const answer = await call(router, "/v1/verify", { request: tdx.request });
    assert.equal(answer.body.verdict.ok, false, url);
    assert.ok(["attestation_rejected", "verifier_unavailable", "evidence_malformed"].includes(answer.body.verdict.result), `${url}: ${answer.body.verdict.result}`);
  }
});

test("POST /v1/collateral gives a page what it needs to verify with the engine itself", async () => {
  for (const [subject, start] of [
    [milan, MILAN_NOW],
    [tdx, TDX_NOW],
  ]) {
    const { router, vendors } = routerAt(start);
    const evidence = { provider: subject.request.provider, evidence: subject.request.evidence };
    const answer = await call(router, "/v1/collateral", { request: evidence });
    assert.equal(answer.status, 200);
    assert.deepEqual(Object.keys(answer.body).sort(), ["alternatives", "collateral", "hardware", "needs", "sources"]);
    assert.equal(answer.body.hardware, subject.request.evidence.tdx ? "tdx" : "sev-snp");
    assert.deepEqual(answer.body.needs, subject.expect.needs);
    assert.ok(answer.body.sources.length >= 2 && answer.body.sources.every((s) => s.from === "upstream" && vendors.requests.includes(s.url)));
    // The page's own engine, with the collateral the router handed over.
    const verdict = engine.verify({ ...subject.request, collateral: answer.body.collateral }, { now: start });
    assert.equal(verdict.result, "ok");
    assert.equal(verdict.trust_anchors, "production");

    const again = await call(router, "/v1/collateral", { request: evidence });
    assert.deepEqual(again.body.collateral, answer.body.collateral);
    assert.ok(again.body.sources.every((s) => s.from === "cache"));
  }
});

test("POST /v1/collateral takes evidence and nothing else", async () => {
  const { router, vendors } = routerAt(MILAN_NOW);
  const evidence = { provider: milan.request.provider, evidence: milan.request.evidence };
  for (const body of [
    { request: { ...evidence, url: "https://evil.example/" } },
    { request: { ...evidence, expect: milan.request.expect } },
    { request: { ...evidence, collateral: {} } },
    { request: evidence, url: "https://evil.example/" },
    { request: evidence, needs: [{ kind: "amd-kds-vcek", product: "Milan", url: "https://evil.example/" }] },
    { request: evidence, receipt: true },
    { url: "https://evil.example/" },
    { request: "https://evil.example/" },
  ]) {
    const refused = await call(router, "/v1/collateral", body);
    assert.equal(refused.status, 400, JSON.stringify(Object.keys(body)));
    assert.equal(refused.body.error.code, "unsupported_request");
  }
  const malformed = await call(router, "/v1/collateral", { request: { provider: "gcp-cvm", evidence: { snp: { report: "00" } } } });
  assert.equal(malformed.status, 400);
  assert.equal(malformed.body.error.code, "evidence_malformed");
  const unknown = await call(router, "/v1/collateral", { request: { provider: "https://evil.example/", evidence: {} } });
  assert.equal(unknown.status, 400);
  assert.equal(unknown.body.error.code, "unsupported_request");
  assert.deepEqual(vendors.requests, []);

  // Evidence that needs nothing gets an empty answer.
  const nitro = vector("nitro.json", "real-nitro-nonce");
  const nothing = await call(router, "/v1/collateral", { request: { provider: nitro.request.provider, evidence: nitro.request.evidence } });
  assert.equal(nothing.status, 200);
  assert.deepEqual(nothing.body, { hardware: "nitro", needs: [], collateral: {}, sources: [], alternatives: [] });

  // A VLEK certificate is not something a router can fetch.
  const vlek = vector("snp.json", "synthetic-vlek-certificate-missing");
  const custom = routerAt(MILAN_NOW, { host: vlek.host.anchors ? { anchors: vlek.host.anchors } : {} });
  const unfetchable = await call(custom.router, "/v1/collateral", { request: { provider: vlek.request.provider, evidence: vlek.request.evidence } });
  assert.equal(unfetchable.status, 503);
  assert.equal(unfetchable.body.error.collateral_error.code, "unfetchable");
  assert.deepEqual(unfetchable.body.needs, vlek.expect.needs);
});

test("createVerifier: the time and the roots come from its options only", async () => {
  const vendors = fakeVendors();
  const collateral = createCollateralSource({ fetch: vendors.fetch, now: clockAt(MILAN_NOW) });
  assert.throws(() => createVerifier({ collateral }), TypeError);
  assert.throws(() => createVerifier({ engine, host: { now: MILAN_NOW } }), /host\.now is not an option/);
  assert.throws(() => createVerifier({ engine, host: { trust: "me" } }), TypeError);

  const verifier = createVerifier({ engine, collateral, now: () => MILAN_NOW });
  const { verdict, collateral: origin, at, sources } = await verifier.verify(milan.request);
  assert.equal(verdict.ok, true);
  assert.equal(origin, "fetched");
  assert.equal(at, MILAN_NOW);
  assert.equal(sources.length, 2);
  // The same evidence years later, when AMD's certificate for it has run out: the clock decides.
  const late = createVerifier({ engine, collateral, now: () => MILAN_NOW + 20 * 365 * 24 * 3600 });
  assert.equal((await late.verify(milan.request)).verdict.result, "attestation_rejected");
  await assert.rejects(createVerifier({ engine, now: () => 1.5 }).verify(milan.request), TypeError);

  // Roots given at construction are copied: changing the caller's object later moves nothing.
  const synthetic = vector("snp.json", "synthetic-milan-vcek");
  const anchors = structuredClone(synthetic.host.anchors);
  const custom = createVerifier({ engine, host: { anchors }, now: () => synthetic.host.now });
  anchors.amd_ark_spki_sha256[0] = "00".repeat(32);
  const underCustom = await custom.verify(synthetic.request);
  assert.equal(underCustom.verdict.ok, true);
  assert.equal(underCustom.verdict.trust_anchors, "custom");
  assert.equal(custom.customAnchors, true);
  assert.equal(verifier.customAnchors, false);
  // The same evidence under the vendors' roots is refused.
  assert.equal((await createVerifier({ engine, now: () => synthetic.host.now }).verify(synthetic.request)).verdict.ok, false);
});

test("a pool verifies the same as an engine", async () => {
  const vendors = fakeVendors();
  const collateral = createCollateralSource({ fetch: vendors.fetch, now: clockAt(TDX_NOW) });
  const verifier = createVerifier({ pool, collateral, now: () => TDX_NOW });
  const { verdict, collateral: origin } = await verifier.verify(tdx.request);
  assert.deepEqual(disagreements(vector("tdx.json", "real-tdx-quote"), verdict), []);
  assert.equal(origin, "fetched");
  assert.deepEqual(await verifier.engineInfo(), engine.version().engine);
  assert.deepEqual(verifier.providers(), engine.providers());
});
