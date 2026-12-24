import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { test } from "node:test";

test("concurrent cold starts share one router and a failed build can be retried", async (t) => {
  // Supply the compiled module as workerd does. The entry and its router run unchanged.
  const hooks = registerHooks({
    load(url, context, nextLoad) {
      if (!url.endsWith("/tee_attest.wasm")) return nextLoad(url, context);
      return {
        format: "module",
        shortCircuit: true,
        source: 'import { readFileSync } from "node:fs"; export default new WebAssembly.Module(readFileSync(new URL(import.meta.url)));',
      };
    },
  });
  t.after(() => hooks.deregister());
  const { default: worker } = await import("../worker.js");
  const request = () => new Request("https://router.example/healthz");
  t.mock.method(console, "error", () => {});
  assert.equal((await worker.fetch(request(), { ANCHORS: "invalid" })).status, 500);
  let builds = 0;
  const env = { get ANCHORS() { builds++; return "{}"; } };
  const replies = await Promise.all(Array.from({ length: 5 }, () => worker.fetch(request(), env)));
  assert.ok(replies.every((r) => r.status === 200));
  assert.equal(builds, 1);
});
