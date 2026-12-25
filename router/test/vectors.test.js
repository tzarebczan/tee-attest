// Every shared vector of spec/vectors/universal that the HTTP API can carry, through the API.
//
// A vector names the host it is judged under (the time, and sometimes other roots or
// registered providers). Over HTTP none of that can be sent: the test builds one router per
// distinct host, the way an operator would configure one, and posts only the request.

import assert from "node:assert/strict";
import { test } from "node:test";
import { Engine } from "@tzarebczan/tee-attest-wasm";
import { allVectors, disagreements, inputOf, opOf } from "../../wasm/test/vector-check.js";
import { createCollateralSource, createRouter, VENDOR_HOSTS } from "../src/index.js";
import { call } from "./helpers.js";

const engine = await Engine.load();
const vectors = allVectors();

/** Vendors that cannot be reached: a vector that expects `verifier_unavailable` must get the engine's own answer. */
const asked = [];
const offline = async (url) => {
  asked.push(String(url));
  throw new TypeError("fetch failed");
};

const routers = new Map();
function routerFor(host = {}) {
  const key = JSON.stringify(host);
  if (!routers.has(key)) {
    const { now, ...fixed } = host;
    const clock = () => now ?? 0;
    routers.set(key, createRouter({ engine, host: fixed, now: clock, collateral: createCollateralSource({ fetch: offline, now: clock }) }));
  }
  return routers.get(key);
}

const byOp = Object.groupBy(vectors, opOf);
const ran = { verify: 0, providers: 0 };

test("every shared vector is either run over HTTP or of a kind the API does not carry", () => {
  // The files grow: these are the counts when this test was written, as lower bounds.
  assert.ok(vectors.length >= 211, `only ${vectors.length} vectors`);
  assert.ok(byOp.verify.length >= 199, `only ${byOp.verify.length} verify vectors`);
  assert.deepEqual(Object.keys(byOp).sort(), ["inspect", "providers", "tls13_exporter", "verify", "workload_digest"]);
  // inspect has no route that returns its summary, and the other two are helpers for callers:
  // those are run against the engine in wasm/test, not here.
  assert.equal(vectors.length - byOp.verify.length - byOp.providers.length, byOp.inspect.length + byOp.tls13_exporter.length + byOp.workload_digest.length);
});

test("every verify vector gets the verdict the spec demands over POST /v1/verify", async (t) => {
  const failures = [];
  let unavailable = 0;
  for (const vector of byOp.verify) {
    const { request, host } = inputOf(vector);
    const answer = await call(routerFor(host), "/v1/verify", { request });
    ran.verify++;
    const wrong = disagreements(vector, answer.body?.verdict ?? {});
    // A rejection is an answer (200). Only "ask again later" is an HTTP error.
    const status = vector.expect.result === "verifier_unavailable" ? 503 : 200;
    if (answer.status !== status) wrong.push(`HTTP status: want ${status}, got ${answer.status}`);
    if (status === 503) {
      unavailable++;
      if (!/^\d+$/.test(answer.headers.get("retry-after") ?? "")) wrong.push("a 503 without Retry-After");
    }
    if (wrong.length > 0) failures.push(`${vector.file} ${vector.name}:\n    ${wrong.join("\n    ")}`);
  }
  assert.deepEqual(failures, []);
  assert.equal(ran.verify, byOp.verify.length);
  assert.ok(unavailable >= 5, `only ${unavailable} vectors that need collateral`);
  assert.ok(routers.size >= 25, `only ${routers.size} distinct hosts`);
  // The offline vendors were asked, and only at vendor addresses.
  assert.ok(asked.length > 0);
  assert.ok(asked.every((url) => VENDOR_HOSTS.includes(new URL(url).hostname)));
  t.diagnostic(`${ran.verify} verify vectors over HTTP, under ${routers.size} host configurations`);
});

test("the providers vectors get their list over GET /v1/providers", async (t) => {
  for (const vector of byOp.providers) {
    const answer = await call(routerFor(inputOf(vector).host), "/v1/providers");
    assert.equal(answer.status, 200);
    assert.deepEqual(disagreements(vector, answer.body), [], vector.name);
    ran.providers++;
  }
  assert.equal(ran.providers, 2);
  t.diagnostic(`${ran.verify + ran.providers} of ${vectors.length} vectors ran over HTTP; ${byOp.inspect.length} inspect and ${byOp.tls13_exporter.length} tls13_exporter vectors have no route`);
});

test("no vector that must fail is ok over HTTP, and the harness can tell", async () => {
  const milan = vectors.find((v) => v.name === "real-milan-vcek");
  const answer = await call(routerFor(milan.host), "/v1/verify", { request: milan.request });
  assert.deepEqual(disagreements(milan, answer.body.verdict), []);
  assert.ok(disagreements({ ...milan, expect: { ...milan.expect, result: "attestation_rejected" } }, answer.body.verdict).length > 0);
  // The same request through a router with another clock: the vector's host cannot be chosen by the caller.
  const late = await call(routerFor({ now: milan.host.now + 20 * 365 * 24 * 3600 }), "/v1/verify", { request: milan.request });
  assert.equal(late.body.verdict.ok, false);
});
