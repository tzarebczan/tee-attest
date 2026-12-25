import assert from "node:assert/strict";
import { test } from "node:test";
import { Engine } from "../js/index.js";
import { disagreements, inputOf, loadVectors, opOf, VECTOR_FILES } from "./vector-check.js";

const engine = await Engine.load();

for (const file of Object.keys(VECTOR_FILES)) {
  test(`every vector of ${file} gets the verdict the spec demands`, () => {
    const failures = [];
    for (const vector of loadVectors(file)) {
      const wrong = disagreements(vector, engine.call(opOf(vector), inputOf(vector)));
      if (wrong.length > 0) failures.push(`${vector.name}:\n    ${wrong.join("\n    ")}`);
    }
    assert.deepEqual(failures, []);
  });
}

test("the harness reports a wrong expectation", () => {
  const vector = structuredClone(loadVectors("snp.json").find((v) => v.name === "real-milan-vcek"));
  const answer = engine.call("verify", inputOf(vector));
  assert.deepEqual(disagreements(vector, answer), []);
  vector.expect.result = "attestation_rejected";
  assert.ok(disagreements(vector, answer).some((w) => w.startsWith("result:")));
  const tampered = structuredClone(loadVectors("nitro.json").find((v) => v.name === "real-nitro-tampered-payload"));
  tampered.expect.checks = [["quote", "pass"]];
  assert.ok(disagreements(tampered, engine.call("verify", inputOf(tampered))).some((w) => w.startsWith("checks:")));
});

test("the harness reports a workload digest in a verdict that is not ok", () => {
  const vector = loadVectors("workload.json").find((v) => v.name === "browser-tee-tampered-layer");
  const answer = engine.call("verify", inputOf(vector));
  assert.deepEqual(disagreements(vector, answer), []);
  for (const workload_digest of ["ab".repeat(32), "", null]) {
    assert.ok(disagreements(vector, { ...answer, workload_digest }).some((w) => w.startsWith("workload_digest of a verdict that is not ok:")));
  }
});

test("no vector that must fail is ever ok, whatever else the answer says", () => {
  let rejected = 0;
  for (const file of Object.keys(VECTOR_FILES)) {
    for (const vector of loadVectors(file)) {
      if (opOf(vector) !== "verify" || vector.expect.result === "ok") continue;
      assert.equal(engine.call("verify", inputOf(vector)).ok, false, vector.name);
      rejected++;
    }
  }
  assert.ok(rejected >= 120, `only ${rejected} failing vectors`);
});

test("verify() takes the time from the host argument", () => {
  const vector = loadVectors("nitro.json").find((v) => v.name === "real-nitro-nonce");
  assert.equal(engine.verify(vector.request, vector.host).ok, true);
  // The same genuine document judged at this machine's time: its certificates expired years ago.
  const today = engine.verify(vector.request);
  assert.equal(today.ok, false);
  assert.deepEqual(today.checks.map((c) => [c.name, c.ok]), [["quote", false]]);
});

test("the exporter helper matches OpenSSL's values", () => {
  const vector = loadVectors("bindings.json").find((v) => v.name === "exporter-tls-aes-256-gcm-sha384-channel-binding");
  assert.equal(engine.tls13Exporter({ hash: "sha384", exporterMasterSecret: vector.input.exporter_master_secret }), vector.expect.value.value);
});
