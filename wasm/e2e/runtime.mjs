// Every shared vector on whatever runtime runs this file, with nothing but the package:
// once on one engine, once through a worker pool in each mode the runtime offers.
//
//   node e2e/runtime.mjs      bun e2e/runtime.mjs      deno run --allow-read e2e/runtime.mjs

import { Engine, VerifierPool } from "../js/index.js";
import { allVectors, disagreements, inputOf, opOf } from "../test/vector-check.js";

const runtime = typeof Bun !== "undefined" ? `Bun ${Bun.version}` : typeof Deno !== "undefined" ? `Deno ${Deno.version.deno}` : `Node ${process.versions.node}`;
const vectors = allVectors();
const verifies = vectors.filter((vector) => opOf(vector) === "verify");
const failures = [];

const engine = await Engine.load();
for (const vector of vectors) failures.push(...disagreements(vector, engine.call(opOf(vector), inputOf(vector))).map((text) => `engine: ${vector.name}: ${text}`));
console.log(`${runtime}: ${vectors.length} vectors on one engine`);

for (const mode of ["workers", "shared", "inline"]) {
  let pool;
  try {
    pool = await VerifierPool.create({ size: mode === "inline" ? 0 : 4, mode });
  } catch (error) {
    console.log(`${runtime}: no "${mode}" pool here (${error.message})`);
    if (mode !== "shared") failures.push(`${mode}: ${error.message}`);
    continue;
  }
  if (pool.mode !== mode) failures.push(`asked for ${mode}, got ${pool.mode}`);
  if (pool.size !== (mode === "inline" ? 0 : 4)) failures.push(`the "${mode}" pool has ${pool.size} workers`);
  const started = performance.now();
  const verdicts = await pool.verifyBatch(verifies.map((vector) => ({ request: vector.request, host: vector.host })));
  const ms = Math.round(performance.now() - started);
  const size = pool.size;
  await pool.close();
  verifies.forEach((vector, index) => failures.push(...disagreements(vector, verdicts[index] ?? {}).map((text) => `${mode}: ${vector.name}: ${text}`)));
  console.log(`${runtime}: ${verifies.length} verifications through a "${mode}" pool of ${size} in ${ms} ms`);
}

for (const line of failures.slice(0, 20)) console.log(`  ${line}`);
console.log(failures.length ? `FAIL ${runtime}` : `PASS ${runtime}`);
if (failures.length) process.exit(1);
