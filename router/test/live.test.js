// Opt-in: the genuine evidence against the vendors' real services.
//
//   TEE_ATTEST_LIVE=1 node --test test/live.test.js
//
// Skipped otherwise: the other tests must pass with no network.

import assert from "node:assert/strict";
import { test } from "node:test";
import { Engine } from "@tzarebczan/tee-attest-wasm";
import { createCollateralSource, createRouter } from "../src/index.js";
import { call, milan, tdx, urls } from "./helpers.js";

const skip = process.env.TEE_ATTEST_LIVE === "1" ? false : "set TEE_ATTEST_LIVE=1 to ask AMD and Intel";
const engine = await Engine.load();
const elapsed = async (work) => {
  const start = performance.now();
  const value = await work();
  return { value, ms: Math.round(performance.now() - start) };
};

test("live: the genuine Milan report, with its certificates fetched from AMD's KDS", { skip }, async (t) => {
  const router = createRouter({ engine, collateral: createCollateralSource({ fetch: globalThis.fetch }) });
  const first = await elapsed(() => call(router, "/v1/verify", { request: milan.request }));
  t.diagnostic(`first call: HTTP ${first.value.status}, ${first.value.body.verdict.result}, collateral ${first.value.body.collateral}, ${first.ms} ms`);
  t.diagnostic(`upstream requests: ${JSON.stringify(router.stats().collateral.upstream_requests)}`);
  assert.equal(first.value.status, 200, JSON.stringify(first.value.body.verdict.error));
  assert.equal(first.value.body.verdict.ok, true, JSON.stringify(first.value.body.verdict.checks));
  assert.equal(first.value.body.verdict.trust_anchors, "production");
  assert.equal(first.value.body.verdict.facts.product, "Milan");
  assert.equal(first.value.body.collateral, "fetched");
  assert.deepEqual(router.stats().collateral.upstream_requests["kdsintf.amd.com"], 2);

  const second = await elapsed(() => call(router, "/v1/verify", { request: milan.request }));
  t.diagnostic(`second call: ${second.value.body.verdict.result}, collateral ${second.value.body.collateral}, ${second.ms} ms`);
  assert.equal(second.value.body.verdict.ok, true);
  assert.equal(second.value.body.collateral, "cache");
  assert.deepEqual(router.stats().collateral.upstream_requests["kdsintf.amd.com"], 2);
});

test("live: the genuine TDX quote, with today's collateral fetched from Intel's PCS", { skip }, async (t) => {
  const router = createRouter({ engine, collateral: createCollateralSource({ fetch: globalThis.fetch }) });
  // Judged now, against what Intel says now: the platform's TCB status may have moved since
  // the quote was made, so it is reported and not demanded.
  const request = { ...tdx.request, policy: { ...tdx.request.policy, optional_checks: ["tcb"] } };
  const first = await elapsed(() => call(router, "/v1/verify", { request }));
  const verdict = first.value.body.verdict;
  t.diagnostic(`first call: HTTP ${first.value.status}, ${verdict.result}, collateral ${first.value.body.collateral}, ${first.ms} ms`);
  t.diagnostic(`upstream requests: ${JSON.stringify(router.stats().collateral.upstream_requests)}`);
  assert.equal(first.value.status, 200, JSON.stringify(verdict.error));
  const quote = verdict.checks.find((check) => check.name === "quote");
  assert.equal(quote?.ok, true, JSON.stringify(verdict.checks));
  assert.equal(verdict.trust_anchors, "production");
  const tcb = verdict.checks.find((check) => check.name === "tcb");
  t.diagnostic(`TCB status today: ${verdict.facts.tcb_status}; advisories ${JSON.stringify(verdict.facts.advisory_ids)}; tcb check ${tcb.ok ? "pass" : "optional"}; verdict ${verdict.result}`);
  assert.deepEqual(router.stats().collateral.upstream_requests, { "api.trustedservices.intel.com": 3, "certificates.trustedservices.intel.com": 1, "kdsintf.amd.com": 0 });

  const second = await elapsed(() => call(router, "/v1/verify", { request }));
  t.diagnostic(`second call: ${second.value.body.verdict.result}, collateral ${second.value.body.collateral}, ${second.ms} ms`);
  assert.equal(second.value.body.collateral, "cache");
  assert.deepEqual(second.value.body.verdict, verdict);
  assert.equal(router.stats().collateral.upstream_requests["api.trustedservices.intel.com"], 3);
});

test("live: the addresses asked are the ones the engine derived", { skip }, async () => {
  const collateral = createCollateralSource({ fetch: globalThis.fetch });
  const { sources } = await collateral.forNeeds(tdx.expect.needs);
  assert.deepEqual(sources.map((source) => source.url).sort(), Object.values(urls.intel).sort());
});
