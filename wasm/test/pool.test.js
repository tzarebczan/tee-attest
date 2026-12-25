import assert from "node:assert/strict";
import { test } from "node:test";
import { Engine, EngineError, VerifierPool } from "../js/index.js";
import { allVectors, disagreements, opOf, trappingModule } from "./vector-check.js";

const vectors = allVectors().filter((vector) => opOf(vector) === "verify");
const calls = vectors.map((vector) => ({ request: vector.request, host: vector.host }));
const engine = await Engine.load();
const single = calls.map((call) => engine.verify(call.request, call.host));

for (const mode of ["workers", "shared", "inline"]) {
  test(`${mode}: a batch of every vector gives each vector's verdict, in order`, async () => {
    const pool = await VerifierPool.create({ mode, size: mode === "inline" ? 0 : 4 });
    try {
      assert.equal(pool.mode, mode);
      assert.equal(pool.size, mode === "inline" ? 0 : 4);
      const seen = [];
      const verdicts = await pool.verifyBatch(calls, { onResult: (index) => seen.push(index) });
      assert.equal(verdicts.length, vectors.length);
      assert.deepEqual([...seen].sort((a, b) => a - b), vectors.map((_, i) => i));
      const failures = vectors.flatMap((vector, i) => disagreements(vector, verdicts[i]).map((w) => `${vector.name}: ${w}`));
      assert.deepEqual(failures, []);
      // Byte for byte what one engine on this thread answers.
      assert.deepEqual(verdicts, single);
    } finally {
      await pool.close();
    }
  });

  test(`${mode}: single calls and concurrent batches do not mix up their answers`, async () => {
    const pool = await VerifierPool.create({ mode, size: mode === "inline" ? 0 : 3 });
    try {
      const [a, b, one] = await Promise.all([pool.verifyBatch(calls.slice(0, 40)), pool.verifyBatch(calls.slice(40, 90)), pool.verify(calls[100].request, calls[100].host)]);
      assert.deepEqual(a, single.slice(0, 40));
      assert.deepEqual(b, single.slice(40, 90));
      assert.deepEqual(one, single[100]);
      assert.deepEqual(await pool.verifyBatch([]), []);
    } finally {
      await pool.close();
    }
  });

  test(`${mode}: an engine that traps gives verifier_unavailable for every item, never ok`, async () => {
    const pool = await VerifierPool.create({ mode, size: mode === "inline" ? 0 : 2, source: trappingModule() }).catch((error) => error);
    if (pool instanceof Error) {
      // Workers check the engine when they start: a pool of broken engines does not start.
      assert.ok(pool instanceof EngineError);
      assert.notEqual(mode, "inline");
      return;
    }
    try {
      const verdicts = await pool.verifyBatch(calls.slice(0, 6));
      for (const verdict of verdicts) {
        assert.equal(verdict.ok, false);
        assert.equal(verdict.result, "verifier_unavailable");
        assert.deepEqual(verdict.checks, []);
      }
      assert.equal((await pool.verify(calls[0].request, calls[0].host)).ok, false);
    } finally {
      await pool.close();
    }
  });
}

for (const mode of ["workers", "shared", "inline"]) {
  test(`${mode}: a request JSON would silently weaken is refused in its place in a batch`, async () => {
    const good = calls.findIndex((call, index) => single[index].ok);
    const weakened = { request: { ...calls[good].request, expect: { ...calls[good].request.expect, nonce: undefined, report_data: undefined } }, host: calls[good].host };
    const pool = await VerifierPool.create({ mode, size: mode === "inline" ? 0 : 2 });
    try {
      const verdicts = await pool.verifyBatch([calls[good], weakened, calls[good], weakened]);
      assert.deepEqual(verdicts.map((verdict) => verdict.result), ["ok", "unsupported_request", "ok", "unsupported_request"]);
      assert.deepEqual(verdicts.map((verdict) => verdict.ok), [true, false, true, false]);
      const sparse = { request: { ...calls[good].request, policy: { optional_checks: new Array(1) } } };
      assert.equal(engine.verify(sparse.request).result, "unsupported_request");
      assert.equal(engine.inspect(sparse.request).error.code, "unsupported_request");
      const broken = { get request() { throw new Error("unreadable"); } };
      const batch = await pool.verifyBatch([calls[good], sparse, broken, { ...calls[good], host: { now: 1n } }, calls[good]]);
      assert.deepEqual(batch.map((v) => v.result), ["ok", "unsupported_request", "unsupported_request", "unsupported_request", "ok"]);
      assert.equal((await pool.verify(weakened.request, weakened.host)).result, "unsupported_request");
      assert.equal((await pool.inspect(weakened.request, weakened.host)).error.code, "unsupported_request");
    } finally {
      await pool.close();
    }
  });
}

test("auto picks shared memory where it exists (Node always has it)", async () => {
  const pool = await VerifierPool.create({ size: 2 });
  try {
    assert.equal(pool.mode, "shared");
    assert.equal(pool.providers().length, 9);
  } finally {
    await pool.close();
  }
});

test("a pool whose workers are killed answers verifier_unavailable, then refuses", async () => {
  const pool = await VerifierPool.create({ mode: "workers", size: 2 });
  const pending = pool.verifyBatch(calls.slice(0, 30));
  await pool.close();
  const verdicts = await pending;
  assert.equal(verdicts.length, 30);
  for (const [i, verdict] of verdicts.entries()) {
    // Answered before the close: the true verdict. Otherwise the wrapper's own answer: not verified.
    if (verdict.engine.name === "tee-attest-core") assert.deepEqual(verdict, single[i]);
    else assert.deepEqual([verdict.ok, verdict.result, verdict.checks], [false, "verifier_unavailable", []]);
  }
  assert.equal((await pool.verify(calls[0].request, calls[0].host)).result, "verifier_unavailable");
  await assert.rejects(pool.verifyBatch(calls.slice(0, 2)), EngineError);
});

test("shared mode is refused where shared memory cannot be used", async () => {
  // What a browser page without COOP and COEP headers looks like to the pool.
  globalThis.crossOriginIsolated = false;
  try {
    await assert.rejects(VerifierPool.create({ mode: "shared", size: 1 }), EngineError);
    const pool = await VerifierPool.create({ size: 2 });
    try {
      assert.equal(pool.mode, "workers");
      assert.deepEqual(await pool.verifyBatch(calls.slice(0, 8)), single.slice(0, 8));
    } finally {
      await pool.close();
    }
  } finally {
    delete globalThis.crossOriginIsolated;
  }
});

test("a script that only awaits the pool is not cut short, and an idle pool does not hold the process", async () => {
  const { execFile } = await import("node:child_process");
  const script = `
    import { VerifierPool } from ${JSON.stringify(new URL("../js/index.js", import.meta.url).href)};
    const pool = await VerifierPool.create({ size: 2 });
    const verdicts = await pool.verifyBatch(Array.from({ length: 12 }, () => ({ request: { provider: "nobody", evidence: {} } })));
    console.log(verdicts.map((v) => v.result).join(","));
  `;
  const output = await new Promise((resolve, reject) => execFile(process.execPath, ["--input-type=module", "-e", script], { timeout: 30_000 }, (error, stdout) => (error ? reject(error) : resolve(stdout))));
  assert.equal(output.trim(), Array(12).fill("unsupported_request").join(","));
});

for (const mode of ["workers", "shared", "inline"]) {
  test(`${mode}: a batch of one good workload and its forgeries passes only the good one`, async () => {
    const names = ["browser-tee-snp", "browser-tee-tampered-layer", "browser-tee-observed-digest-missing", "browser-tee-snp-tampered-report", "browser-tee-tdx"];
    const batch = names.map((name) => vectors.find((vector) => vector.name === name));
    const pool = await VerifierPool.create({ mode, size: mode === "inline" ? 0 : 2 });
    try {
      const verdicts = await pool.verifyBatch(batch.map(({ request, host }) => ({ request, host })));
      assert.deepEqual(verdicts.map((verdict) => [verdict.result, verdict.workload_digest]), batch.map(({ expect }) => [expect.result, expect.workload_digest]));
      assert.deepEqual(verdicts.map((verdict) => verdict.ok), [true, false, false, false, true]);
    } finally {
      await pool.close();
    }
  });
}

test("computeWorkloadDigest gives the digest of the shared vector and refuses a malformed manifest", () => {
  const { input, expect } = allVectors().find((vector) => vector.name === "digest-fixed-value");
  assert.equal(engine.computeWorkloadDigest(input.manifest), expect.value.value);
  assert.throws(() => engine.computeWorkloadDigest({ ...input.manifest, layers: [] }), EngineError);
});
