// Measure the engine: one verification per hardware kind on one thread, then batches through
// the worker pool. Numbers depend on the machine and on what else it is doing.
// Run: node bench.mjs [batch size, default 400]

import { readFileSync } from "node:fs";
import { Engine, VerifierPool } from "./js/index.js";
import { loadVectors } from "./test/vector-check.js";

const batchSize = Number(process.argv[2] ?? 400);
const pick = (file, name) => loadVectors(file).find((vector) => vector.name === name);
const cases = {
  "sev-snp (genuine Milan, RSA-4096 PSS x3 + P-384)": pick("snp.json", "real-milan-vcek"),
  "nitro (genuine, 5 certificates + COSE, P-384)": pick("nitro.json", "real-nitro-nonce"),
  "tdx (genuine DCAP v4 quote + Intel collateral)": pick("tdx.json", "real-tdx-quote"),
};

const started = performance.now();
const engine = await Engine.load();
console.log(`engine: ${readFileSync(new URL("./pkg/tee_attest.wasm", import.meta.url)).length} bytes, loaded and instantiated in ${(performance.now() - started).toFixed(0)} ms`);

console.log("\none thread:");
for (const [label, vector] of Object.entries(cases)) {
  for (let i = 0; i < 5; i++) engine.verify(vector.request, vector.host);
  const times = [];
  for (let i = 0; i < 40; i++) {
    const t = performance.now();
    const verdict = engine.verify(vector.request, vector.host);
    times.push(performance.now() - t);
    if (!verdict.ok) throw new Error(`${label} did not verify`);
  }
  times.sort((a, b) => a - b);
  console.log(`  ${label}: median ${times[20].toFixed(2)} ms, p90 ${times[36].toFixed(2)} ms`);
}

const mixed = Object.values(cases);
const calls = Array.from({ length: batchSize }, (_, i) => ({ request: mixed[i % mixed.length].request, host: mixed[i % mixed.length].host }));
console.log(`\nbatches of ${batchSize} mixed verifications:`);
let baseline;
for (const [mode, size] of [["inline", 0], ["workers", 1], ["workers", 2], ["workers", 4], ["workers", 8], ["shared", 2], ["shared", 4], ["shared", 8]]) {
  const pool = await VerifierPool.create({ mode, size });
  await pool.verifyBatch(calls.slice(0, Math.max(8, size * 4)));
  const best = [];
  for (let round = 0; round < 3; round++) {
    const t = performance.now();
    const verdicts = await pool.verifyBatch(calls);
    best.push(performance.now() - t);
    if (verdicts.some((verdict) => !verdict.ok)) throw new Error("a batch item did not verify");
  }
  await pool.close();
  const ms = Math.min(...best);
  baseline ??= ms;
  console.log(`  ${mode.padEnd(7)} x${size}: ${ms.toFixed(0)} ms, ${((batchSize / ms) * 1000).toFixed(0)} verifications/s, ${(baseline / ms).toFixed(2)}x`);
}
